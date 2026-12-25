# Text description (draft for the submission form)

**Qubro SecOps Agent: evidence-grounded triage, human-approved action**

**Built with Nebius Token Factory (NVIDIA Nemotron 3.5 Super VL), Tavily, Composio and Toloka.**

Security analysts get screenshots, network diagrams and logs, and need to know what happened and what to do. A model can
read them, but it can also invent a CVE or a fix. Qubro lets the model propose, and lets sources and people decide.

Live demo (no login): https://qubro-secops-agent.onrender.com

**What it does**
- Redacts secrets and public IPs locally before anything is sent.
- Reads the screenshot, diagram and logs and returns indicators, boxes on the image, a topology and claims.
- Checks every CVE and fixed-version claim against trusted sources with a deterministic verifier.
- Computes the blast radius and severity in code.
- Sends unsupported claims to a human expert for review.
- Creates a GitHub issue only after a signed human approval, and records each step in a hash-chained audit log.

**Nebius and NVIDIA.** Nebius Token Factory is called directly through its chat completions API with
`nvidia/Nemotron-3.5-Super-VL`, sending redacted text and image in one multimodal request and validating the JSON answer.

**Partner tools.** Tavily retrieves and extracts the sources the verifier checks. Composio performs the approved GitHub
action. Toloka provides human expert review of unsupported claims (claims are uploaded by hand; the app reads verdicts).

**Status.** A working prototype on synthetic cases. Live runs have been made with each service on a test setup. Model
accuracy has not been measured. It can be tried without any key in replay mode, which uses placeholder model answers.
