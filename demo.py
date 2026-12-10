from time import perf_counter
from system import System


def run(label, fn, *args):
    start = perf_counter()
    result = fn(*args)
    elapsed = (perf_counter() - start) * 1000

    print(f"  {label:<35} {elapsed:10.3f} ms")
    return result


def check(label, result, expected=True):
    if result != expected:
        raise RuntimeError(f"{label}: FAILED")

    print(f"  [OK] {label}: {result}")


def main():

    # 1. System setup
    print("\n[1] System setup")

    s = run("ParGen", System, 3)

    isk_a, ipk_a = run("IKeyGen (Issuer A)", s.ikeygen)
    isk_b, ipk_b = run("IKeyGen (Issuer B)", s.ikeygen)

    osk, opk = run("OKeyGen", s.okeygen)

    # 2. Credential issuance
    print("\n[2] Credential issuance")

    attributes = (42, 18, 7)

    print(f"  Issuer A signs attributes {attributes}")

    cred = run("Issue", s.issue, isk_a, attributes)

    valid = run("VfCred", s.vfcred, ipk_a, attributes, cred)
    check("Valid credential", valid)

    # 3. Presentation policy
    print("\n[3] Presentation policy")
    print("  Authorized issuers: A and B")

    issuers = [ipk_a, ipk_b]

    pol = run("PresPolicy", s.policy, issuers)

    valid = run("VfPolicy", s.vfpolicy, pol, issuers)
    check("Valid policy", valid)
    pol = s.prepare_policy(pol, issuers)  # Validate and cache the policy before generating or verifying presentations.

    # 4. Anonymous presentation
    print("\n[4] Anonymous presentation")

    epoch = 123
    ctx = b"verifier nonce"
    disclosed = {1: 18}

    print(f"  Epoch: {epoch}")
    print("  Disclosed attributes: (*, 18, *)")
    print("  Issuer: hidden")

    token = run(
        "Present", s.present,
        opk, ipk_a, cred, attributes,
        epoch, pol, ctx, disclosed
    )

    # 5. Verification
    print("\n[5] Presentation verification")

    valid = run(
        "Verify", s.verify,
        token, pol, opk, epoch, ctx, disclosed
    )
    check("Valid presentation", valid)

    valid = run(
        "Wrong context", s.verify,
        token, pol, opk, epoch, b"wrong", disclosed
    )
    check("Modified context", valid, False)

    valid = run(
        "Wrong attribute", s.verify,
        token, pol, opk, epoch, ctx, {1: 19}
    )
    check("Modified attribute", valid, False)

    # 6. Selective opening
    print("\n[6] Selective opening")

    tests = [
        ("Issuer A", ipk_a, epoch, True),
        ("Issuer B", ipk_b, epoch, False),
        ("Issuer A", ipk_a, epoch + 1, False)
    ]

    for name, issuer, e, expected in tests:

        print(f"\n  Target: {name}, epoch {e}")

        key = run(
            "OKeyDerive", s.okeyderive,
            opk, osk, issuer, e
        )

        result = run(
            "Open", s.open,
            token, opk, key, issuer, e
        )

        check("Opening result", result, expected)

    print("\nAll checks passed.")


if __name__ == "__main__":
    main()