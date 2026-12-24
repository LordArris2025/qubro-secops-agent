# Third-party software and services

| Component | Use | Licence |
|---|---|---|
| FastAPI, Pydantic | API and schemas | MIT |
| Uvicorn, HTTPX, NetworkX | Server, HTTP client, graphs | BSD-3-Clause |
| Pillow | Image handling | MIT-CMU |
| python-multipart, pytesseract | Uploads, OCR wrapper | Apache-2.0 |
| Tesseract OCR | OCR engine (installed separately) | Apache-2.0 |
| composio (optional) | Live GitHub action | See the package's licence |
| pytest, ruff (development) | Tests and lint | MIT |

Versions are constrained in `requirements*.txt`. Hosted services, used with your own accounts under their terms: Nebius
Token Factory, Tavily, Composio, GitHub, Toloka. The model is NVIDIA Nemotron 3.5 Super VL, under its provider's terms.
Product names belong to their owners; their mention does not imply endorsement.
