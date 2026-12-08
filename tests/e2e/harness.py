"""Clients shared by the tests and the parity step."""
import json
import os
import subprocess
import time

import requests

from omada import Controller

WORK = os.environ["E2E_WORK"]
SERVICE = os.environ["E2E_SERVICE_URL"]


def state():
    with open(WORK + "/state.json") as f:
        return json.load(f)


def controller():
    s = state()
    ctl = Controller(s["url"], s["username"], s["password"], s["verify"])
    ctl.login()
    return ctl


class Api:
    def __init__(self):
        s = state()
        self.tokens, self.repo = s["tokens"], s["repo"]

    def wait_ready(self, timeout=60):
        deadline = time.time() + timeout
        while True:
            try:
                requests.get(SERVICE + "/health", timeout=3).raise_for_status()
                return
            except requests.RequestException:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)

    def request(self, method, path, body=None, token="full"):
        headers = {"Authorization": "Bearer " + self.tokens[token]} if token else {}
        r = requests.request(method, SERVICE + "/api/v1" + path, json=body, headers=headers, timeout=60)
        return r.status_code, r.json()

    def ok(self, method, path, body=None):
        status, data = self.request(method, path, body)
        assert status == 200, f"{method} {path}: {status} {data}"
        return data

    def plan(self):
        return self.ok("POST", "/plan")

    @staticmethod
    def changes(plan):
        return sorted((c["action"], c["name"]) for c in plan["changes"])

    def apply(self, *expected):
        """Plan, check the plan is exactly `expected`, apply it."""
        plan = self.plan()
        assert self.changes(plan) == sorted(expected)
        self.ok("POST", "/apply", {"plan_id": plan["id"]})

    def sync(self):
        self.ok("POST", "/apply", {"plan_id": self.plan()["id"]})

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, *args], check=True, capture_output=True,
                              text=True).stdout.strip()

    def commits(self):
        return int(self.git("rev-list", "--count", "HEAD"))
