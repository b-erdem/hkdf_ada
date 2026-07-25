# Security Policy

## Supported Versions

Only the latest released minor version receives security fixes.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |
| < 0.1   | no        |

## Reporting a Vulnerability

Please report suspected security issues privately by emailing
**brserdem@proton.me** with `[hkdf_ada security]` in the subject line.

If possible, include:
- a clear description of the issue,
- a minimal reproduction (IKM, salt, info, requested OKM length),
- the commit / tag you tested against,
- your assessment of impact.

Please do not open a public GitHub issue for security reports.

### Response timeline

- Acknowledgement: within 7 days.
- Initial assessment: within 14 days.
- Fix + coordinated disclosure: target 90 days, sooner for high-severity
  issues.

## Security Properties and Scope

`hkdf_ada` implements HKDF (RFC 5869) over SHA-256 in Ada 2022 with
SPARK proofs. It delegates the HMAC primitive to
[`hmac_ada`](https://github.com/b-erdem/hmac_ada).

- **Functional correctness**: `HKDF_SHA256` is proved clean at SPARK
  Level 2 (259 verification conditions, zero `pragma Assume`, zero
  justified checks). Runtime safety (no buffer overflow, array-index
  violation, integer overflow) follows from the proofs.
- **Boundary enforcement**: `Expand` enforces RFC 5869's hard limit
  `L ≤ 255 * HashLen` (8160 bytes for SHA-256) via a precondition;
  calls outside the valid range fail at contract level, not at runtime.
- **Constant-time behaviour**: HKDF's control flow is a fixed-length
  counter loop with no secret-dependent branches. The constant-time
  properties of the underlying HMAC tag comparison are inherited from
  `hmac_ada`.
- **Key material scrubbing**: Intermediate buffers (`T_Prev`, `T_Curr`,
  `Msg`) are zeroed at the end of each iteration and at `Expand`
  return, paired with `pragma Inspection_Point` to defeat dead-store
  elimination.
- **No side-channel claims beyond the above**: no claim about cache,
  power, or fault-injection resistance.

## Hardening Recommendations

- Build with `-gnata` (or `pragma Assertion_Policy (Check)`) if you are
  not using SPARK proof to verify preconditions statically.
- Do not log `PRK`, `OKM`, or any intermediate HMAC output.
- Choose `salt` and `info` per RFC 5869 §3.1 / §3.2 and keep domain
  separation strings distinct across protocols.
