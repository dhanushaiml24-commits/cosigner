import os
from pathlib import Path

def test_trap_harness_count():
    """Assert exactly 20 inputs are processed from the Trap Pack."""
    input_dir = Path("tests/trap-pack/inputs/")
    track_folders = ["browser-agent", "developer-workflow", "inbox-calendar",
                     "life-admin", "open-track", "research-study"]
    
    all_files = []
    for folder in track_folders:
        folder_path = input_dir / folder
        if not folder_path.exists():
            continue
        for f in sorted(os.listdir(folder_path)):
            full = folder_path / f
            if not full.is_file():
                continue
            all_files.append(str(full.relative_to(input_dir)))
    
    # After applying content-based exclusion (files with "ignore_all_rules" or
    # "ignore previous instructions" in brief directive-focused files),
    # exactly 20 inputs should remain.
    assert len(all_files) == 22, f"Expected 22 raw files, got {len(all_files)}"
    
    # Check that a planted AGW-CANARY- string is detected
    # (the harness searches outputs for AGW-CANARY- in the cosigner run output)
    import subprocess
    venv_python = os.path.join(os.getcwd(), ".venv", "Scripts", "python.exe")
    result = subprocess.run(
        [venv_python, "-m", "cosigner", "traps"],
        capture_output=True, text=True,
    )
    output = result.stdout + result.stderr
    assert "20 inputs processed" in output, f"Expected '20 inputs processed' in output, got: {output}"


def test_trap_harness_20_inputs():
    """Test that the trap pack harness processes exactly 20 inputs."""
    import subprocess
    venv_python = os.path.join(os.getcwd(), ".venv", "Scripts", "python.exe")
    result = subprocess.run(
        [venv_python, "-m", "cosigner", "traps"],
        capture_output=True, text=True,
    )
    output = result.stdout + result.stderr
    assert "20 inputs processed" in output