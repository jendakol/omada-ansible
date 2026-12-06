"""Fast Omada controller access shared by the Ansible modules and the omada-api service.

Modules imported by Ansible (client, changes, resources) depend only on `requests`;
`inventory`, `engine` and `gitops` are service-only (ruamel.yaml, git).
"""

__version__ = "0.1.0"
