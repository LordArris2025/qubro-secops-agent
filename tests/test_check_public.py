import importlib.util
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_public_ready.py"




def make_repo(tmp_path: Path) -> Path:
    # the script locates the repo via its own location, so copy it in
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "check_public_ready.py").write_text(SCRIPT.read_text())
    for name, body in (("LICENSE", "x\n"), ("README.md", "x\n"), (".env.example", "TAVILY_API_KEY=\n")):
        (tmp_path / name).write_text(body)

    def g(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    g("init", "-q")
    g("config", "user.email", "t@example.com")
    g("config", "user.name", "t")
    g("add", "-A")
    g("commit", "-qm", "base")
    return tmp_path


def run_in(repo: Path):
    r = subprocess.run([sys.executable, str(repo / "scripts" / "check_public_ready.py")],
                       cwd=repo, capture_output=True, text=True)
    return r.returncode, r.stdout


def git(repo: Path, *a):
    subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True)


def test_clean_repo_passes(tmp_path):
    repo = make_repo(tmp_path)
    code, out = run_in(repo)
    assert code == 0 and out.startswith("OK")


def test_known_fake_values_are_ignored_but_real_looking_ones_are_not(tmp_path):
    repo = make_repo(tmp_path)
    fake = "AKIA" + "IOSFODNN7EXAMPLE"
    (repo / "t.py").write_text(f'K = "{fake}"\n')
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "fake")
    assert run_in(repo)[0] == 0
    real = "tvly-" + "dev-Zq81KxmP4nB7vL2c"
    (repo / "t.py").write_text(f'K = "{real}"\n')
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "real")
    code, out = run_in(repo)
    assert code == 1 and "Tavily key" in out and real not in out  # flagged, and never printed in full


def test_secret_deleted_later_is_still_found_in_history(tmp_path):
    repo = make_repo(tmp_path)
    real = "ak_" + "Zq81KxmP4nB7vL2cR9"
    (repo / "n.txt").write_text(f"COMPOSIO_API_KEY={real}\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "oops")
    git(repo, "rm", "-q", "n.txt")
    git(repo, "commit", "-qm", "remove")
    code, out = run_in(repo)
    assert code == 1 and "history@" in out and real not in out


def test_committed_env_file_is_reported(tmp_path):
    repo = make_repo(tmp_path)
    (repo / ".env").write_text("DRY_RUN=true\n")
    git(repo, "add", "-f", ".env")
    git(repo, "commit", "-qm", "env")
    code, out = run_in(repo)
    assert code == 1 and ".env" in out


def test_module_imports_cleanly():
    spec = importlib.util.spec_from_file_location("cpr", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert callable(mod.main)
