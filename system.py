"""Research prototype; trusted in-memory objects only, not a wire protocol."""
import secrets
import hashlib
from dataclasses import dataclass
from types import MappingProxyType
import pymcl
from pymcl import Fr, GT, g1 as G1, g2 as G2, r as q, pairing

ZERO = Fr("0")
Z1 = G1 * ZERO
Z2 = G2 * ZERO
GT_ONE = pairing(G1, G2) ** ZERO


# --------------------------------------------------------------------
# Scalar and group utilities
# --------------------------------------------------------------------

def rnd():
    """Sample a nonzero scalar in Z_q."""
    return secrets.randbelow(q - 1) + 1

def inv(x):
    """Compute the multiplicative inverse modulo the group order."""
    return pow(x, -1, q)

def enc(x):
    """Encode transcript objects deterministically, with type tags and lengths."""
    if isinstance(x, int):
        return b'i' + x.to_bytes(32, 'big')
    if isinstance(x, bytes):
        return b'b' + len(x).to_bytes(8, 'big') + x
    for cls, tag in ((GT, b't'), (pymcl.G1, b'1'), (pymcl.G2, b'2')):
        if isinstance(x, cls):
            data = x.serialize()
            return tag + len(data).to_bytes(8, 'big') + data
    if isinstance(x, (tuple, list)):
        return b'l' + len(x).to_bytes(8, 'big') + b''.join((enc(v) for v in x))
    raise TypeError(type(x))

def H(*x):
    """Hash the encoded transcript to a scalar modulo q."""
    return int.from_bytes(hashlib.sha256(enc(x)).digest(), 'big') % q

def E(a, b):
    """MCL uses the paper's e(G1, G2) convention."""
    return pairing(a, b)

def power(a, s):
    """G1/G2 use additive notation; GT uses multiplicative notation."""
    scalar = Fr(str(s % q))
    return a ** scalar if isinstance(a, GT) else a * scalar

def prod(a, b):
    """Apply the group law in either representation."""
    return a * b if isinstance(a, GT) else a + b

def one(a):
    """Return the neutral element of the corresponding group."""
    return GT_ONE if isinstance(a, GT) else Z2 if isinstance(a, pymcl.G2) else Z1

def same(a, b):
    return type(a) is type(b) and a == b

def lin(target, terms, values):
    """Evaluate a product of bases raised to indexed witness scalars."""
    out = one(target)
    for i, b in terms:
        out = prod(out, power(b, values[i]))
    return out


# --------------------------------------------------------------------
# Generalized Schnorr / Fiat-Shamir proof
# --------------------------------------------------------------------

def prove(rows, w, context):
    """Prove all representation equations using shared witness responses."""
    
    k = [rnd() for _ in w]
    A = tuple((lin(t, b, k) for t, b in rows))
    c = H(b'proof', context, rows, A)
    return (A, tuple(((a + c * b) % q for a, b in zip(k, w))))

def verify(rows, proof, context, n):
    """Recompute the challenge and check every Schnorr equation."""
    A, z = proof
    if len(A) != len(rows) or len(z) != n or any((not 0 <= v < q for v in z)):
        return False
    # Fiat-Shamir binds the commitments and the entire public statement.
    c = H(b'proof', context, rows, A)
    return all((same(lin(t, b, z), prod(a, power(t, c))) for (t, b), a in zip(rows, A)))

def bit_prove(C, bit, r, h, context, i):
    """Schnorr OR proof: C commits to either 0 or 1."""
    targets = (C, C - G2)
    other = 1 - bit
    e, z, A = [0, 0], [0, 0], [None, None]
    e[other], z[other] = rnd(), rnd()
    A[other] = power(h, z[other]) - power(targets[other], e[other])
    k = rnd()
    A[bit] = power(h, k)
    challenge = H(b'range-bit', context, i, C, A)
    e[bit] = (challenge - e[other]) % q
    z[bit] = (k + e[bit] * r) % q
    return tuple(e), tuple(z)


def bit_verify(C, proof, h, context, i):
    e, z = proof
    if len(e) != 2 or len(z) != 2:
        return False
    if any(not isinstance(v, int) or not 0 <= v < q for v in (*e, *z)):
        return False
    targets = (C, C - G2)
    A = [power(h, z[b]) - power(targets[b], e[b]) for b in (0, 1)]
    return sum(e) % q == H(b'range-bit', context, i, C, A)


@dataclass(frozen=True)
class PreparedPolicy:
    # Trusted local snapshot; never deserialize this object from a prover.
    pk: tuple
    digest: bytes
    index: object
    pair_v_y2: object
    pair_v_g2: object


class System:

    # --------------------------------------------------------------------
    # System parameters
    # --------------------------------------------------------------------

    def __init__(self, L, lambda1=238, lambda2=16):
        assert L > 0 and 0 < lambda1 <= 256 and lambda2 >= 0 and 2 ** (lambda1 + lambda2) < q
        self.L = L
        self.l1 = lambda1
        self.l2 = lambda2
        # Hash-to-curve avoids publishing known discrete-log relations between bases.
        self.y1 = pymcl.G1.hash(b'y1')
        self.y2 = pymcl.G2.hash(b'y2')
        self.range_h = pymcl.G2.hash(b'range-h')
        self.bases = tuple(
            pymcl.G1.hash(b'attr' + i.to_bytes(4, 'big'))
            for i in range(L)
        )
        self.B = E(G1, G2)
        self.attr_pairings = tuple(E(h, G2) for h in self.bases)
        self.y1_pairing = E(self.y1, G2)
        self.y2_pairing = E(G1, self.y2)
        # Precompute inverse attribute pairings to avoid repeated GT inversions online.
        self.neg_attr_pairings = tuple(power(h, -1) for h in self.attr_pairings)
        # Cache fixed inverse and identity bases used in the proof equations.
        self.neg_B = power(self.B, -1)
        self.neg_epoch_base = power(G1, -2 ** self.l2)
        # Hash public parameters once so transcripts need only a fixed-size digest.
        self.params_digest = hashlib.sha256(enc((self.y1, self.y2, self.bases,
                                                self.range_h, self.l1, self.l2))).digest()

    def attr(self, a):
        """Encode the attribute vector as the algebraic hash H(a)."""
        if len(a) != self.L or any((not 0 <= v < q for v in a)):
            raise ValueError('attributes')
        return lin(G1, list(enumerate(self.bases)), a)

    def issuer_id(self, pk):
        """Truncate the public-key hash to lambda1 bits."""
        return int.from_bytes(hashlib.sha256(enc(pk)).digest(), 'big') >> 256 - self.l1

    def identity(self, pk, epoch):
        """Concatenate the issuer identifier and epoch without modular wraparound."""
        if not 0 <= epoch < 2 ** self.l2:
            raise ValueError('epoch')
        return (self.issuer_id(pk) << self.l2) + epoch


    # --------------------------------------------------------------------
    # Groth signatures and credential issuance
    # --------------------------------------------------------------------

    def ikeygen(self):
        v = rnd()
        return (v, power(G2, v))

    def sign(self, sk, msg, dual=False):
        """Groth_1 signs G1 messages; dual=True swaps the source groups."""
        u, v = sk
        g, h, y = (G2, G1, self.y2) if dual else (G1, G2, self.y1)
        z = rnd()
        t = prod(msg[-1], power(y, v))
        for a, b in zip(msg[:-1], u):
            t = prod(t, power(a, b))
        return (power(h, inv(z)), power(prod(y, power(g, v)), z), power(t, z))

    def check(self, pk, msg, sig, dual=False):
        """Check both Groth pairing equations."""
        U, V = pk
        R, S, T = sig
        g, h, y = (G2, G1, self.y2) if dual else (G1, G2, self.y1)
        e = (lambda a, b: E(b, a)) if dual else E
        if same(R, one(R)):
            return False
        rhs = e(msg[-1], h) * e(y, V)
        for a, b in zip(msg[:-1], U):
            rhs *= e(a, b)
        return e(S, R) == e(y, h) * e(g, V) and e(T, R) == rhs

    def issue(self, sk, a):
        """Sign a single group element encoding all attributes."""
        return self.sign(((), sk), (self.attr(a),))

    def vfcred(self, pk, a, cred):
        return self.check(((), pk), (self.attr(a),), cred)


    # --------------------------------------------------------------------
    # Presentation policies
    # --------------------------------------------------------------------

    def policy(self, issuers):
        """Authenticate each allowed issuer key together with its hashed identifier."""
        u, v = (rnd(), rnd())
        pk = (power(G1, u), power(G1, v))
        return (pk, tuple(((p, self.sign(((u,), v), (power(G2, self.issuer_id(p)), p), True)) for p in issuers)))

    def vfpolicy(self, pol, issuers):
        """Check the expected issuer set and all policy signatures."""
        (U, V), entries = pol
        return sorted((enc(p) for p, s in entries)) == sorted((enc(p) for p in issuers)) and all((self.check(((U,), V), (power(G2, self.issuer_id(p)), p), s, True) for p, s in entries))


    def prepare_policy(self, pol, issuers):
        """Validate and snapshot a policy outside the online presentation phase."""
        if not self.vfpolicy(pol, issuers):
            raise ValueError('invalid policy')
        # Copy group elements by group operations to detach from caller objects.
        U, V = (p + Z1 for p in pol[0])
        # Index issuer signatures for constant-time average lookup without scanning the policy.
        index = MappingProxyType({enc(p): tuple(x + one(x) for x in sig)
                                  for p, sig in pol[1]})
        # Cache the policy digest and static pairings for reuse in online proofs.
        return PreparedPolicy((U, V), hashlib.sha256(enc(pol)).digest(),
                              index, E(V, self.y2), E(V, G2))

    # --------------------------------------------------------------------
    # Gentry anonymous IBE
    # --------------------------------------------------------------------

    def okeygen(self):
        """Generate the Gentry master secret and public parameters."""
        w = rnd()
        return (w, (power(G1, w), *(power(G2, rnd()) for _ in range(3))))

    def encrypt(self, pk, id, s=None, msg=None):
        """Encrypt a GT element; presentations use the neutral element."""
        s = rnd() if s is None else s
        msg = GT_ONE if msg is None else msg
        gp, h1, h2, h3 = pk
        c1 = power(prod(gp, power(G1, -id)), s)
        c2 = power(self.B, s)
        c3 = msg * power(E(G1, h1), -s)
        x = H(b'ibe', c1, c2, c3)
        return (c1, c2, c3, power(E(G1, h2) * power(E(G1, h3), x), s))

    def derive(self, pk, w, id):
        """Derive three randomized identity-specific key components."""
        if w == id:
            raise ValueError('identity equals master secret')
        return tuple(((r, power(prod(h, power(G2, -r)), inv((w - id) % q))) for h in pk[1:] for r in [rnd()]))

    def decrypt(self, key, c):
        """Return the plaintext or None (the rejection symbol in the paper)."""
        c1, c2, c3, c4 = c
        (r1, h1), (r2, h2), (r3, h3) = key
        x = H(b'ibe', c1, c2, c3)
        if c2 == GT_ONE or c4 != E(c1, prod(h2, power(h3, x))) * power(c2, r2 + x * r3):
            return None
        return c3 * E(c1, h1) * power(c2, r1)


    # --------------------------------------------------------------------
    # Selective opening
    # --------------------------------------------------------------------

    def okeyderive(self, pk, w, issuer, epoch):
        """Restrict the opening key to one issuer-epoch pair."""
        return self.derive(pk, w, self.identity(issuer, epoch))

    def open(self, token, pk, key, issuer, epoch):
        """Test selective opening on a previously verified presentation."""
        # First check that the supplied key matches the claimed identity.
        test_message = self.decrypt(key, self.encrypt(pk, self.identity(issuer, epoch)))
        if test_message is None or test_message != GT_ONE:
            raise ValueError('mislabeled opening key')
        # None must be handled before comparing with an MCL group element.
        msg = self.decrypt(key, token[0])
        return msg is not None and msg == GT_ONE


    # --------------------------------------------------------------------
    # Signature randomization
    # --------------------------------------------------------------------

    @staticmethod
    def rand(sig):
        """Rerandomize a Groth signature without changing its signed message."""
        r, s, t = sig
        b = rnd()
        return (power(r, inv(b)), power(s, b), power(t, b))


    # --------------------------------------------------------------------
    # Presentation proof relations
    # --------------------------------------------------------------------

    def rows(self, c, blind, pol, opk, epoch, disclosed, commitments):
        """Build public representation equations for the joint NIZK."""
        R, S, T, P, Q, W, K, J = blind
        U, V = pol.pk
        gp, h1, h2, h3 = opk
        c1, c2, c3, c4 = c
        x = H(b'ibe', c1, c2, c3)
        B = self.B
        # Witness indices: 0=alpha, 1=beta, 2=gamma, 3=delta1, 4=delta2,
        # 5=issuer_id, 6=id, 7=s, 8=t, 9+i=attribute i.
        rows = [
            # (1a) Credential S pairing equation.
            (self.y1_pairing, [(0, E(S, R)), (3, power(E(G1, K), -1))]),
            # (1b) Credential T equation, including hidden attributes.
            (GT_ONE, [(1, E(T, R)), (3, power(E(self.y1, K), -1))] + [(9 + i, h) for i, h in enumerate(self.neg_attr_pairings)]),
            # (2) Policy T equation: shared issuer-key blinding witness.
            (pol.pair_v_y2, [(2, E(P, W)), (3, power(E(G1, K), -1)), (4, power(E(U, J), -1))]),
            # Bind the blinded issuer identifier to its scalar witness.
            (Z2, [(4, J), (5, -G2)]),
            # (3) Encode id = 2^lambda2 * issuer_id + epoch.
            (power(G1, epoch), [(6, G1), (5, self.neg_epoch_base)]),
            # IBE C1: auxiliary witness t = id * s.
            (c1, [(7, gp), (8, -G1)]),
            # IBE C2: bind the encryption randomness s.
            (c2, [(7, B)]),
            # IBE C3: enforce encryption of the neutral GT element.
            (c3, [(7, power(E(G1, h1), -1))]),
            # IBE C4: enforce the ciphertext authentication relation.
            (c4, [(7, E(G1, h2) * power(E(G1, h3), x))]),
            # Enforce C2^id = B^t, hence t = id * s.
            (GT_ONE, [(6, c2), (8, self.neg_B)]),
        ]
        # (4) Equality predicates on selected attributes (zero-based indices).
        for i, v in sorted(disclosed.items()):
            if not 0 <= i < self.L or not 0 <= v < q:
                raise ValueError('disclosure')
            rows.append((power(G1, v), [(9 + i, G1)]))
        # Link the weighted bit commitments to the existing issuer_id witness.
        Csum = Z2
        for i, C in enumerate(commitments):
            Csum = Csum + power(C, 2 ** i)
        rows.append((Csum, [(5, G2), (9 + self.L, self.range_h)]))
        return rows

    def context(self, c, blind, pol, opk, epoch, disclosed, ctx):
        """Bind the proof to parameters, policy, ciphertext, epoch and session context."""
        # Bind the full parameters and policy through their precomputed digests.
        return (self.params_digest, c, blind, pol.digest, opk, epoch, tuple(sorted(disclosed.items())), ctx)


    # --------------------------------------------------------------------
    # Anonymous presentation
    # --------------------------------------------------------------------

    def present(self, opk, issuer, cred, a, epoch, pol, ctx, disclosed=None, show_size=True):
        """Construct an anonymous presentation and its proof of knowledge."""
        disclosed = {} if disclosed is None else disclosed
        if not self.vfcred(issuer, a, cred):
            raise ValueError('credential')
        # Retrieve the authorized issuer signature directly from the prepared index.
        sig = pol.index.get(enc(issuer))
        if sig is None:
            raise ValueError('issuer not authorized')
        # Reuse the issuer identifier when constructing the IBE identity.
        j = self.issuer_id(issuer)
        if not 0 <= epoch < 2 ** self.l2:
            raise ValueError('epoch')
        id = (j << self.l2) + epoch
        s = rnd()
        c = self.encrypt(opk, id, s)
        # Independently rerandomize the credential and policy signature.
        R, S, T = self.rand(cred)
        P, Q, W = self.rand(sig)
        al, be, ga, d1, d2 = [rnd() for _ in range(5)]
        # Blind signature components and both issuer representations.
        blind = (R, power(S, inv(al)), power(T, inv(be)), P, Q, power(W, inv(ga)), power(issuer, inv(d1)), power(G2, j * inv(d2)))
        w = [al, be, ga, d1, d2, j, id, s, id * s % q, *a]
        # Pedersen commitments to the little-endian bits of issuer_id.
        bits = [(j >> i) & 1 for i in range(self.l1)]
        rs = [rnd() for _ in bits]
        commitments = tuple(power(G2, b) + power(self.range_h, r)
                            for b, r in zip(bits, rs))
        w.append(sum((2 ** i) * r for i, r in enumerate(rs)) % q)
        # Hash the shared transcript once instead of serializing it for every bit proof.
        context = hashlib.sha256(enc((self.context(c, blind, pol, opk, epoch, disclosed, ctx),
                   self.range_h, commitments))).digest()
        rows = self.rows(c, blind, pol, opk, epoch, disclosed, commitments)
        if not all((same(t, lin(t, b, w)) for t, b in rows)):
            raise ValueError('unsatisfied statement')
        proof = prove(rows, w, context)
        bit_proofs = tuple(bit_prove(C, b, r, self.range_h, context, i)
                           for i, (C, b, r) in enumerate(zip(commitments, bits, rs)))
        token = (c, blind, proof, commitments, bit_proofs)

        if show_size:
            # Measure the encoded proof and the complete presentation in bytes.
            main_size = len(enc(proof))
            range_size = len(enc((commitments, bit_proofs)))
            proof_size = len(enc((proof, commitments, bit_proofs)))
            token_size = len(enc(token))

            print(f"  Main NIZK:    {main_size} bytes ({main_size / 1024:.2f} KiB)")
            print(f"  Range proof:  {range_size} bytes ({range_size / 1024:.2f} KiB)")
            print(f"  Total proof:  {proof_size} bytes ({proof_size / 1024:.2f} KiB)")
            print(f"  Full token:   {token_size} bytes ({token_size / 1024:.2f} KiB)")
        return token


    # --------------------------------------------------------------------
    # Presentation verification
    # --------------------------------------------------------------------

    def verify(self, token, pol, opk, epoch, ctx, disclosed=None):
        """Verify against an independently trusted policy and opener public key."""
        disclosed = {} if disclosed is None else disclosed
        try:
            c, blind, proof, commitments, bit_proofs = token
            R, S, T, P, Q, W, K, J = blind
            U, V = pol.pk
            if not 0 <= epoch < 2 ** self.l2 or c[1] == GT_ONE:
                return False
            if same(R, Z2) or same(P, Z1):
                return False
            # Public policy S equation, checked outside the NIZK.
            # Reuse static pairings while checking the randomized policy signature.
            if E(P, Q) != self.y2_pairing * pol.pair_v_g2:
                return False
            if len(commitments) != self.l1 or len(bit_proofs) != self.l1:
                return False
            if any(not isinstance(C, pymcl.G2) for C in commitments):
                return False
            # Reconstruct the same shared digest once for all proof checks.
            context = hashlib.sha256(enc((self.context(c, blind, pol, opk, epoch, disclosed, ctx),
                       self.range_h, commitments))).digest()
            if not verify(self.rows(c, blind, pol, opk, epoch, disclosed, commitments),
                          proof, context, 10 + self.L):
                return False
            return all(bit_verify(C, bp, self.range_h, context, i)
                       for i, (C, bp) in enumerate(zip(commitments, bit_proofs)))
        except (ValueError, TypeError, IndexError, AttributeError, ZeroDivisionError):
            return False
