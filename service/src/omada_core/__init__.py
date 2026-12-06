"""Fast Omada controller access shared by the Ansible modules and the omada-api service.

Modules imported by Ansible (client, resources) must stay Python 3.6 compatible (ansible-runner platform-python)
and depend only on `requests`.
"""

__version__ = "0.1.0"
