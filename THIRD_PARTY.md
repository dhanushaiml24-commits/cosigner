# Third-party components

All application source in this repository is original. The following packages are installed
from PyPI by `pip install -e .`. Licenses are taken from installed distribution metadata;
consult each distribution for full text.

| Package | Used for | License |
| --- | --- | --- |
| FastAPI | Local dashboard HTTP routes | MIT |
| Uvicorn | Local ASGI server on `127.0.0.1` | BSD-3-Clause |
| httpx | Optional live LLM call and dashboard test client | BSD-3-Clause |
| Jinja2 | Dashboard templates | BSD-3-Clause |
| pydantic | Live model output schema | MIT |
| python-multipart | Form parsing for CSRF-protected posts | Apache-2.0 |
| python-dotenv | Optional `COSIGNER_HOME/.env` loading | BSD-3-Clause |
| tzdata | Timezone data on Windows | Apache-2.0 |
| pytest | Test runner used by the fresh-clone verification | MIT |
| setuptools | Build backend | PSF / MIT-style license |

No CSS framework, icon pack, font service, analytics, or remote asset is used. The dashboard
uses inline CSS and inline SVG only. No runtime data or secret is fetched from a third party.
The optional `COSIGNER_LLM_KEY` is read only from the environment or `COSIGNER_HOME/.env`; no
source file or repository artifact contains a credential. The fresh-clone check installs the
declared package with `pip install -e .` and runs the full suite and demos without an API key.
