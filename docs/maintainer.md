# Maintainer walkthrough

Start with `stillgrant/core.py`: policy defines desired grants, snapshot defines observed grants, `evaluate` returns one check per scoped resource and lifecycle condition. Absence is accepted only after a successful complete observation. `collectors.py` handles GET calls and fixed local commands; `evidence.py` hashes and reproduces the report; `cli.py` refuses comparisons with changed policies or reused observations. `web/assets/app.js` renders only redacted JSON, never remote credentials.

To explain the project in an interview, reproduce `demo`, change one fixture role, run tests, and show FAIL → UNKNOWN is not considered resolved. Then perform the authorized lab run in `live.md` and retain execution evidence. Do not claim experience with products that have not been tested or that were not used. A synthetic benchmark is not a production security improvement.
