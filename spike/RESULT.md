# CrowdSec spike result

🇬🇧 English | 🇫🇷 [Français](RESULT.fr.md)

- Date: 2026-12-12
- CrowdSec version: v1.8.3
- Machine / OS: (complète : ta machine et ton OS ou WSL)
- Command: spike/run_spike.sh

## Output

    tok_benign_A     hostile=False flagged_by=-                            PASS
    tok_benign_B     hostile=False flagged_by=-                            PASS
    tok_benign_C     hostile=False flagged_by=-                            PASS
    tok_hostile_H1   hostile=True  flagged_by=q1-token-multi-ip            PASS
    tok_hostile_H2   hostile=True  flagged_by=q2-token-enumeration         PASS
    tok_hostile_H3   hostile=True  flagged_by=q3-token-weak-signals        PASS

    Q1 reproducible: PASS
    Q2 reproducible: PASS
    Q3 reproducible: PASS
    Q4 decision with non-IP scope 'token': PASS
    Q5 bouncer API serves token decisions (/v1/decisions + stream): PASS

## Preregistered outcome (docs/PREREGISTRATION.md, section 2)

- Q1 token used from N IPs: reproducible yes
- Q2 token enumerating paths: reproducible yes
- Q3 cumulative weak signals per token: reproducible yes (bayesian bucket)
- Q4 non-IP scope decision: yes (scope "token", type "revoke")
- Q5 bouncer can read token decisions: yes via the local API; a token-aware
  bouncer script (revoke or restrict a token on the gateway) is not written yet

## Decision applied

Q1-Q3 all reproducible: plan B is the default (CrowdSec MCP collection +
token-aware bouncer + the benchmark). The standalone engine is built only if
the benchmark later shows a measured gap against baseline B1 (CrowdSec grouped
by token) and B2 (per-token EWMA).

## Limits observed

- Tiny hand-made dataset (6 actors); scenarios were written against it. This
  shows feasibility, not detection quality.
- The bayesian bucket is a sliding window (leakspeed): no exponential decay,
  no weighting across heterogeneous rules. Whether that matters is a
  benchmark question, not a spike question.
- Replay uses event time, so decisions need a long duration in the profile to
  stay visible (spike only).
- The script needs Linux x86-64 (release binaries); Docker variant not tested.