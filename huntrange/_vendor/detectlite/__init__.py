"""detectlite: a dependency-free, Sigma-compatible (subset) detection engine.

Runs detection rules over local log files and reports alerts mapped to
MITRE ATT&CK.  Purely defensive: it reads logs and rules, never executes
anything it reads and never touches the network.

Not affiliated with the SigmaHQ project.
"""

__version__ = "1.1.0"

__all__ = ["__version__"]
