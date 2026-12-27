"""Measure repeat verification on authored data. Do not pass real build artifacts."""
import json
from pathlib import Path
import platform
from statistics import median
import tempfile
from time import perf_counter

from scripts.build_calls import Inputs


def _measure(root, count, size, repetitions=3):
    collection = Inputs(root, root / "reports")
    block = bytes(range(256)) * 256
    for index in range(count):
        path = root / f"part-{index}.dat"
        with path.open("wb") as stream:
            for _ in range(size // len(block)):
                stream.write(block)
            stream.write(block[:size % len(block)])
        _, digest = collection.capture(path, inventory=True)
        if len(digest) != 64:
            raise ValueError("Invalid benchmark digest")

    def metadata_only():
        for path, state in collection.states.items():
            if Inputs._identity(path) != state:
                raise ValueError("Benchmark input changed")

    def sample(check):
        times = []
        for _ in range(repetitions):
            start = perf_counter()
            check()
            times.append(1000 * (perf_counter() - start))
        return round(median(times), 2)

    stats = {"files": count, "size": size, "samples": repetitions,
             "metadata_ms": sample(metadata_only), "verification_ms": sample(collection.confirm)}
    return stats


def main():
    for count, size in ((1, 4096), (4, 16 << 20), (500, 8192)):
        with tempfile.TemporaryDirectory() as directory:
            result = _measure(Path(directory), count, size)
            print(json.dumps({"platform": platform.system(), "python": platform.python_version(), **result}))


if __name__ == "__main__":
    main()
