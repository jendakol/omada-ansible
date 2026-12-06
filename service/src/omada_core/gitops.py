"""Commit inventory files after a successful apply. Never pushes."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Dict, List, Optional


class GitError(RuntimeError):
    pass


class Git(object):
    def __init__(self, workdir: str, author_name: Optional[str] = None, author_email: Optional[str] = None):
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
        p = subprocess.run(cmd, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if p.returncode != 0:
            raise GitError("git %s: %s" % (" ".join(args), p.stderr.strip()))
        return p.stdout

    def _rel(self, path: Path) -> str:
        return os.path.relpath(str(Path(path).resolve()), str(self.root))

    def dirty(self, paths: List[Path]) -> List[Path]:
        if not paths:
            return []
        out = self._run("status", "--porcelain", "--untracked-files=all", "--", *[self._rel(p) for p in paths])
        changed = set(line[3:].strip() for line in out.splitlines())
        return [p for p in paths if self._rel(p) in changed]

    def diff(self, paths: List[Path]) -> str:
        if not paths:
            return ""
        rel = [self._rel(p) for p in paths]
        tracked = self._run("ls-files", "--", *rel).split()
        out = self._run("diff", "HEAD", "--", *tracked) if tracked else ""
        for r in rel:
            if r not in tracked and (self.root / r).exists():
                out += "new file %s\n" % r
        return out

    def commit(self, paths: List[Path], message: str) -> Dict[str, object]:
        """Commit exactly `paths` (other staged/dirty files are left alone)."""
        paths = self.dirty(paths)
        if not paths:
            return {"committed": False, "files": []}
        rel = [self._rel(p) for p in paths]
        self._run("add", "--", *rel)
        self._run("commit", "-q", "-m", message, "--only", "--", *rel)
        sha = self._run("rev-parse", "HEAD").strip()
        return {"committed": True, "sha": sha, "files": rel}

    def restore(self, paths: List[Path]) -> List[str]:
        """Drop uncommitted changes of `paths` (tracked files only)."""
        rel = [self._rel(p) for p in self.dirty(paths)]
        tracked = self._run("ls-files", "--", *rel).split() if rel else []
        if tracked:
            self._run("checkout", "HEAD", "--", *tracked)
        return tracked
