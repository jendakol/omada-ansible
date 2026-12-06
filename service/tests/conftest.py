import subprocess
import textwrap

import pytest

PF_YAML = textwrap.dedent("""\
    ---
    # Port forwards (test fixture)

    port_forward_rules:
      # HTTPS
      - name: "web"
        enabled: true
        wan_interface: "WAN2"
        external_port: "443"
        forward_device: "server"
        forward_port: "443"
        protocol: tcp
        description: "HTTPS"

      # SSH
      - name: "ssh"
        enabled: true
        wan_interface: "WAN2"
        external_port: "29"
        forward_device: "server"
        forward_port: "22"
        protocol: tcp

    # Field Descriptions: trailing comment block
    """)

FILES = {
    "00_controller.yml": "---\nomada_controller_url: https://controller.example.invalid\nomada_site: test\n"
                         "omada_username: u\nomada_password: p\nverify_ssl: true\nomada_auto_cleanup: true\n",
    "infra_devices.yml": "---\ndevices:\n  - name: server\n    ip: \"192.0.2.10\"\n"
                         "  - name: nas\n    ip: \"192.0.2.20\"\n",
    "nat_port_forward.yml": PF_YAML,
}


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo)] + list(args), check=True, stdout=subprocess.PIPE,
                          universal_newlines=True).stdout


@pytest.fixture
def repo(tmp_path):
    """A git repo whose subdirectory is the inventory; plus an unrelated dirty file."""
    root = tmp_path / "repo"
    inv = root / "net" / "inventory"
    vars_dir = inv / "group_vars" / "all"
    vars_dir.mkdir(parents=True)
    for name, text in FILES.items():
        (vars_dir / name).write_text(text)
    (root / "other.txt").write_text("base\n")
    git(root, "init", "-q")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init")
    (root / "other.txt").write_text("user wip\n")
    git(root, "add", "other.txt")  # staged WIP must survive our commits
    return {"root": root, "inv": inv, "pf": vars_dir / "nat_port_forward.yml"}
