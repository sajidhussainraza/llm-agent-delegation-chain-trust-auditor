# Contributing

Issues and pull requests are welcome.

- Keep the tool dependency-free (standard library only, Python 3.9+).
- Every new rule needs a unit test and an OWASP LLM / MITRE ATLAS mapping.
- Evidence must stay redacted; never print a raw secret, email or payload.
- Run `python3 -m unittest discover -s tests -v` before submitting.
