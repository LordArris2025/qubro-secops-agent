# Hackathon requirements and where the evidence is

Status words: **Met** (evidence in this repository), **Pending** (to be done before submission).
This is the author's own checklist, not an official ruling. The Official Rules govern.

Project technologies: Nebius Token Factory (NVIDIA Nemotron 3.5 Super VL), Tavily, Composio, Toloka.

| Requirement | Status | Evidence |
|---|---|---|
| Uses Nebius Token Factory and/or Nebius AI Cloud with a direct runtime call | Met | [`app/clients/nebius.py`](../app/clients/nebius.py) posts to `/chat/completions`; [live answer](evidence/README.md) |
| Reasonably applies Nebius | Met | The model reads the screenshot, diagram and logs; see [ARCHITECTURE.md](ARCHITECTURE.md#where-the-model-sits) |
| NVIDIA model (bonus category) | Met | `nvidia/Nemotron-3.5-Super-VL`, image and text in one request |
| Tavily functional runtime call (bonus category) | Met | [`app/clients/tavily.py`](../app/clients/tavily.py), `scripts/smoke_tavily.py` |
| Composio functional runtime call (bonus category) | Met | [`app/clients/composio_gh.py`](../app/clients/composio_gh.py), `scripts/smoke_composio.py` |
| Public repository with a detectable open-source licence | **Pending** (make the repository public) | [LICENSE](../LICENSE) (Apache-2.0), [NOTICE](../NOTICE) |
| README with setup instructions | Met | [README](../README.md#quick-start-no-keys-needed) |
| Demo URL, or clear install and run instructions for a local project | Met: hosted demo and local instructions | [live demo](https://qubro-secops-agent.onrender.com), [USER_GUIDE.md](USER_GUIDE.md) |
| Text description: features, Nebius products used and how | Met as a draft; **Pending** in the submission form | [SUBMISSION_TEXT.md](SUBMISSION_TEXT.md) |
| Demo video under 3 minutes, public on YouTube, with audio explaining the Nebius use | Uploaded (2:21); **Pending:** set visibility to Public | [video](https://youtu.be/OuHsLxv8uZU) |
| Feedback on Nebius and partner technology | **Pending** (submission form) | |
| Materials in English | Met | |
| New project, or significant updates explained | Met | Built for this hackathon from v1; [CHANGELOG](../CHANGELOG.md) and git history |
| Works as described | Met for the documented scope | [Status table](../README.md#status-v35---read-this-first), `make test` |
| Third-party software and licences listed | Met | [THIRD_PARTY.md](../THIRD_PARTY.md) |
| Free to test until judging ends | Met for replay mode | No key or payment needed. Live mode uses the reviewer's own accounts |
