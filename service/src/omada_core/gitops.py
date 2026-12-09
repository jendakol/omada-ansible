"""Commit inventory files after a successful apply. Never pushes."""

import os
import subprocess
from pathlib import Path


class GitError(RuntimeError):
    pass


class Git:
    def __init__(self, workdir: str, author_name: str | None = None, author_email: str | None = None):
        self.workdir = str(workdir)
        self.env = dict(os.environ)
        if author_name:
            self.env.update(GIT_AUTHOR_NAME=author_name, GIT_COMMITTER_NAME=author_name)
        if author_email:
            self.env.update(GIT_AUTHOR_EMAIL=author_email, GIT_COMMITTER_EMAIL=author_email)
        self.root = Path(self._run("rev-parse", "--show-toplevel").strip())
        self.workdir = str(self.root)  # all paths below are root-relative

    def _run(self, *args: str) -> str:
        # safe.directory: the repo is owned by the host user, the container may differ
        cmd = ["git", "-c", "safe.directory=*", "-C", self.workdir] + list(args)
        p = subprocess.run(cmd, env=self.env, capture_output=True, text=True)
        if p.returncode != 0:
            raise GitError(f"git {' '.join(args)}: {p.stderr.strip()}")
        return p.stdout

    def _rel(self, path: Path) -> str:
        return os.path.relpath(str(Path(path).resolve()), str(self.root))

    rel = _rel

    def git_path(self, name: str) -> Path:
        """A file inside the git dir (also right for submodules and worktrees)."""
        return self.root / self._run("rev-parse", "--git-path", name).strip()

    def head_files(self, directory: Path) -> list[str]:
        """Root-relative paths of the files directly in `directory` at HEAD."""
        rel = self._rel(directory)
        out = self._run("ls-tree", "-z", "--name-only", "HEAD", "--", rel + "/")
        return sorted(p for p in out.split("\0") if p)

    def head_text(self, rel: str) -> str:
        """Content of a root-relative file at HEAD (the working copy is not touched)."""
        return self._run("show", f"HEAD:{rel}")

    def dirty(self, paths: list[Path]) -> list[Path]:
        if not paths:
            return []
        out = self._run("status", "--porcelain", "-z", "--untracked-files=all", "--", *[self._rel(p) for p in paths])
        changed = set()
        fields = iter(out.split("\0"))
        for entry in fields:
            if entry:
                changed.add(entry[3:])
                if entry[0] in "RC":
                    next(fields, None)  # rename/copy: the source path follows
        return [p for p in paths if self._rel(p) in changed]

    def diff(self, paths: list[Path]) -> str:
        if not paths:
            return ""
        rel = [self._rel(p) for p in paths]
        tracked = self._run("ls-files", "--", *rel).split()
        # fixed format whatever the user's git config says (the diff is parsed to mask secrets)
        out = self._run("-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff", "--no-textconv",
                        "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", "HEAD", "--", *tracked) if tracked else ""
        for r in rel:
            if r not in tracked and (self.root / r).exists():
                out += f"new file {r}\n"
        return out

    def commit(self, paths: list[Path], message: str) -> dict[str, object]:
        """Commit exactly `paths` (other staged/dirty files are left alone)."""
        paths = self.dirty(paths)
        if not paths:
            return {"committed": False, "files": []}
        rel = [self._rel(p) for p in paths]
        self._run("add", "--", *rel)
        self._run("commit", "-q", "-m", message, "--only", "--", *rel)
        sha = self._run("rev-parse", "HEAD").strip()
        return {"committed": True, "sha": sha, "files": rel}

    def restore(self, paths: list[Path], created: set[Path] = frozenset()) -> list[str]:
        """Drop uncommitted changes of `paths`; files not in HEAD are removed only if listed in `created`."""
        done = []
        for path in self.dirty(paths):
            rel = self._rel(path)
            if self._run("ls-tree", "--name-only", "HEAD", "--", rel).strip():
                self._run("checkout", "HEAD", "--", rel)
            elif path in created:
                self._run("rm", "-q", "--cached", "-f", "--ignore-unmatch", "--", rel)
                path.unlink(missing_ok=True)
            else:
                continue
            done.append(rel)
        return done
