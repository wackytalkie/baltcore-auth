# v0.4.0 host-hook regression evidence

Observed 2026-12-07 on branch `r11-join`. The uncommitted `tests/test_v040.py`
was copied into a fresh `git archive HEAD` tree, so the tests ran against the
unchanged v0.3.0 source. The run used Python `-B`, disabled bytecode writes and
exited 1 with all four tests red:

| Test | Old-code failure |
|---|---|
| `test_version_is_040` | expected `0.4.0`, got `0.3.0` |
| `test_signup_can_mark_only_a_new_account_domain_exempt` | `Auth.signup()` rejected `domain_exempt` |
| `test_on_verified_runs_with_activation_in_the_same_commit` | `AuthConfig` rejected `on_verified` |
| `test_google_request_hook_allows_one_new_exempt_account` | `AuthConfig` rejected `google_signup_allowed` |

Rerun the old-code check by archiving the current committed `HEAD`, copying
`tests/test_v040.py` into that tree, and running that file with the repository
virtualenv and the archive directory first on `PYTHONPATH`.
