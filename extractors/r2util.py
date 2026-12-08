"""
OriginTrace — radare2 helpers

radare2 is an optional system dependency: present in the production image,
usually absent on a developer machine. Extractors call these helpers instead
of spawning r2 blindly, so a missing binary degrades analysis rather than
breaking it.
"""
import functools
import logging
import shutil
import subprocess
from typing import Any, Optional

logger = logging.getLogger("origintrace.r2")

ANALYSIS_TIMEOUT_S = 30


def r2_available() -> bool:
    """True when a radare2 executable is on PATH."""
    return bool(shutil.which("r2") or shutil.which("radare2"))


def open_r2(file_path: str) -> Optional[Any]:
    """Open ``file_path`` in radare2, or return None when r2 cannot be used."""
    if not r2_available():
        return None
    try:
        import r2pipe
    except ImportError:
        logger.warning("[r2] radare2 is installed but the r2pipe package is missing")
        return None
    # -2 silences r2's stderr (analysis chatter, terminal escape codes);
    # anal.timeout stops a hostile binary from holding analysis forever.
    return r2pipe.open(file_path, flags=["-2", "-e", f"anal.timeout={ANALYSIS_TIMEOUT_S}"])


@functools.lru_cache(maxsize=1)
def r2ghidra_available() -> bool:
    """True when the r2ghidra decompiler plugin is installed (`pdg` exists)."""
    r2 = shutil.which("r2") or shutil.which("radare2")
    if not r2:
        return False
    try:
        out = subprocess.run([r2, "-q", "-c", "pdg?", "--"], capture_output=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(out.strip())


def decompile(r2: Any) -> Optional[str]:
    """
    Decompile the function at the current seek.

    Uses r2ghidra when the plugin is installed; otherwise radare2's built-in
    pseudo-decompiler (`pdc`), which is cruder but always present.
    """
    try:
        ghidra = r2.cmdj("pdgj")
    except Exception as e:
        logger.debug(f"[r2] pdgj failed: {e}")
        ghidra = None
    if isinstance(ghidra, dict) and ghidra.get("code"):
        return str(ghidra["code"])
    pseudo = str(r2.cmd("pdc") or "").strip()
    return pseudo or None


def current_seek(r2: Any) -> int:
    """Return radare2's current seek address (0 when it cannot be read)."""
    try:
        return int(str(r2.cmd("s")).strip().split()[0], 16)
    except (ValueError, IndexError, AttributeError):
        return 0
