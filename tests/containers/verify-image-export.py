"""Run the trusted checkout receiver with python -I -S -B."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


# Resolve only the adjacent checkout implementation, never the transfer or cwd.
_path = Path(__file__).resolve().parents[2] / "scripts" / "image_export_receiver.py"
_spec = spec_from_file_location("_image_export_receiver", _path)
_receiver = module_from_spec(_spec)
_spec.loader.exec_module(_receiver)
verify_evidence = _receiver.verify_evidence
verify = _receiver.verify


if __name__ == "__main__":
    raise SystemExit(_receiver.main())
