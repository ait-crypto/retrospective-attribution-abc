# Demo for retrospective attribution for issuer-hiding attribute-based credentials

## Installation and Usage

### Requirements

- Python 3.12 or later
- `pymcl` (Python bindings for the MCL pairing-based cryptographic library)

### Running the Demo

Make sure that `system.py` and `demo.py` are located in the
same directory, then run:

```bash
python3 demo.py
```

The demonstration executes the complete workflow of the
issuer-hiding attribute-based credential scheme with selective
opening:

1. **System setup:** generation of public parameters, two issuer
   key pairs, and an opening authority key pair.
2. **Credential issuance:** issuance and verification of a
   credential containing three attributes.
3. **Presentation policy:** generation and verification of a
   policy authorizing both issuers, followed by policy precomputation.
4. **Anonymous presentation:** generation of a presentation
   revealing one attribute while hiding the remaining attributes
   and the issuer's identity.
5. **Presentation verification:** verification of the presentation,
   including negative tests with a modified context and a modified
   disclosed attribute.
6. **Selective opening:** generation of opening keys and testing
   whether the presentation originates from a specific issuer
   at a specific epoch.

The script displays the execution time of each cryptographic
primitive in milliseconds, the serialized presentation size,
and the results of the verification and opening tests.

If all tests succeed, the following message is displayed:

```text
All checks passed.
```
