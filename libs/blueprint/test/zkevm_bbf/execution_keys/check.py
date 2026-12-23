"""Regenerate trusted generic-executor keys and verify fresh proofs in separate processes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, *args, accept=True):
    result = subprocess.run([binary, *map(str, args)], capture_output=True)
    if result.returncode != (0 if accept else 1):
        raise RuntimeError(f"{args} returned {result.returncode}\n"
                           f"{result.stdout[-3000:].decode(errors='replace')}\n"
                           f"{result.stderr[-3000:].decode(errors='replace')}")
    return result.stdout.decode()


def setup(binary, directory, name, capacities):
    path = directory / f"{name}.vk"
    output = run(binary, "setup", name, path, *capacities)
    fields = {}
    for line in output.splitlines():
        if line.startswith(("key_keccak=", "constraint_system=", "fixed_commitment=", "rows=")):
            fields.update((k, v if k in {"key_keccak", "constraint_system", "fixed_commitment"} else int(v))
                          for k, v in (word.split("=") for word in line.split()))
    fields["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return path, fields


def build_keys(binary, backend, profiles, tmp):
    supported = run(binary, "profiles").splitlines()
    if not supported or len(supported) != len(profiles) or set(supported) != set(profiles):
        raise RuntimeError(f"{backend} profile inventory differs: helper {supported}, manifest {sorted(profiles)}")
    directory = tmp / backend
    directory.mkdir()
    keys = {}
    for name, profile in profiles.items():
        path, identifiers = setup(binary, directory, name, profile["capacities"])
        if identifiers != profile["fingerprint"]:
            raise RuntimeError(f"{backend}/{name} key fingerprint changed: {identifiers}")
        keys[name] = (path, identifiers["key_keccak"])
    frame_digests = [p["fingerprint"]["constraint_system"] for name, p in profiles.items()
                     if name.startswith(("static-", "call-"))]
    if len(set(frame_digests)) != len(frame_digests):
        raise RuntimeError(f"{backend} reuses a constraint system across distinct call profiles")
    return keys


def check_proof(binary, backend, name, keys, tmp, peer=None):
    key, key_id = keys[name]
    proof = tmp / f"{backend}-{name}.proof"
    run(binary, "prove-reference", key, key_id, 7, proof)
    run(binary, "verify", key, key_id, 7, proof)
    if peer:
        peer_binary, peer_key = peer
        run(peer_binary, "verify", *peer_key, 7, proof)
    run(binary, "verify", key, key_id, 8, proof, accept=False)
    run(binary, "verify", key, "0" * 64, 7, proof, accept=False)
    if name.startswith(("static-", "call-")):
        run(binary, "verify-changed-frame", key, key_id, 7, proof, accept=False)
        op, fork = name.split("-")
        other_fork = "paris" if fork == "nil" else "nil"
        run(binary, "verify", *keys[f"{op}-{other_fork}"], 7, proof, accept=False)
    other = next((v for n,v in keys.items() if n != name), None)
    if other:
        run(binary, "verify", *other, 7, proof, accept=False)
    encoded = proof.read_bytes()
    damaged = tmp / "damaged.proof"
    for variant in (encoded[:-1], encoded + b"\0", encoded[:40] + bytes(32) + encoded[72:]):
        damaged.write_bytes(variant)
        run(binary, "verify", key, key_id, 7, damaged, accept=False)
    print(f"{backend}/{name} verified in a separate process, {len(encoded)} proof bytes", flush=True)


def main(binary, backend, manifest_path, wide_binary=None):
    profiles = json.loads(manifest_path.read_text())["backends"]
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        keys = build_keys(binary, backend, profiles[backend], tmp)
        if wide_binary:
            wide = build_keys(wide_binary, "bn254_wide", profiles["bn254_wide"], tmp)
            for name in keys:
                if name != "baseline" and keys[name][0].read_bytes() != wide[name][0].read_bytes():
                    raise RuntimeError(f"Compact and wide helper keys differ for {name}")
            check_proof(wide_binary, "bn254_wide", "baseline", wide, tmp)
        for name in sorted(keys, key=lambda n: (not n.endswith("-nil"), n)):
            peer = (wide_binary, wide[name]) if wide_binary and name != "baseline" else None
            check_proof(binary, backend, name, keys, tmp, peer)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], Path(sys.argv[3]), *sys.argv[4:])
