import json
import sys
from pathlib import Path
import hashlib
import zipfile

# File endings that are considered executable, archive, or structured data formats
EXECUTABLE_EXTENSIONS = (".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".bat", ".sh", ".ps1")
ARCHIVE_EXTENSIONS = (".jar", ".war", ".ear", ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".deb", ".rpm", ".nupkg")
STRUCTURED_EXTENSIONS = ARCHIVE_EXTENSIONS + (".json", ".xml", ".yaml", ".yml", ".toml", ".class", ".elf", ".exe", ".dll", ".so", ".dylib")

# Adding SBOM creator information
def add_sbom_creator(trivy_sbom: Path, result_sbom: Path):
    with open(trivy_sbom, "rb") as f:
        # json.load() will convert the JSON into a Python dictionary
        backend_sbom = json.load(f)

    authors = {"vendor": "Voltfang GmbH", "name": "Name", "email": "email@email.com"}

    # Add creator only if not already present
    if "authors" not in backend_sbom["metadata"]:
        backend_sbom["metadata"]["authors"] = authors

    # Save updated SBOM
    with open(result_sbom, "w") as f:
        json.dump(backend_sbom, f, indent=2)


# Computing jar to sha-512 hash
def sha125_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# Adding the hash information to each component in the SBOM
def add_hash_to_sbom(result_sbom: Path, jar_digest):
    with open(result_sbom, "r") as f:
        sbom = json.load(f)

    hashes = {"alg": "SHA-512", "content": jar_digest}

    for component in sbom.get("components"):
        component["hashes"] = [hashes]

    # Save updated SBOM
    with open(result_sbom, "w") as f:
        json.dump(sbom, f, indent=2)


# Can either be "declared" or "concluded". If no license information is available, it should be set to "concluded".
def distribution_licences(result_sbom: Path):
    with open(result_sbom, "r") as f:
        sbom = json.load(f)

    for component in sbom.get("components"):
        if not component.get("licenses"):
            component["licenses"] = {"acknowledgement": "concluded"}

    # Save updated SBOM
    with open(result_sbom, "w") as f:
        json.dump(sbom, f, indent=2)


# This method can be used for executable, archive, and structured data formats.
def contains_bsi_field(result_sbom: Path, file_extension, bsi_field: str, bsi_value_true: str, bsi_value_false: str):
    with open(result_sbom, "r") as f:
        sbom = json.load(f)

    # Check if the main component is an application
    metadata = sbom.get("metadata")
    component = metadata.get("component")
    if component.get("type") == "application":
        if "properties" not in component:
            component["properties"] = []
        elif f"bsi:component:{bsi_field}" not in [property["name"] for property in component["properties"]]:
            component["properties"].append({"name": f"bsi:component:{bsi_field}", "value": bsi_value_true})

    for component in sbom.get("components"):
        component_name = component.get("name")
        if "properties" not in component:
            component["properties"] = []

        if component_name.endswith(tuple(file_extension)):
            component["properties"].append({"name": f"bsi:component:{bsi_field}", "value": bsi_value_true})
            continue

        for property in component.get("properties"):
            property_name = property.get("name")
            if property_name == f"bsi:component:{bsi_field}":
                continue

        component["properties"].append({"name": f"bsi:component:{bsi_field}", "value": bsi_value_false})


    # Save updated SBOM
    with open(result_sbom, "w") as f:
        json.dump(sbom, f, indent=2)

def component_filename(result_sbom: Path):
    with open(result_sbom, "r") as f:
        sbom = json.load(f)

    for component in sbom.get("components"):
        if "properties" not in component:
            component["properties"] = []

        for property in component["properties"]:
            if "FilePath" in property["name"]:
                filename = property["value"].split("/")[-1]
            if property["name"] == "bsi:component:filename" and property["value"] != "":
                continue

        component["properties"].append({"name": f"bsi:component:filename", "value": filename})

    # Save updated SBOM
    with open(result_sbom, "w") as f:
        json.dump(sbom, f, indent=2)


def main():
    if len(sys.argv) != 4:
        print("Please enter as follows: python script.py <raw_sbom.json> <target.jar> <out_sbom.json>")
        sys.exit(1)

    trivy_sbom = Path(sys.argv[1])
    jar = Path(sys.argv[2])
    result_sbom = Path(sys.argv[3])

    add_sbom_creator(trivy_sbom, result_sbom)
    jar_digest = sha125_file(jar)
    add_hash_to_sbom(result_sbom, jar_digest)
    distribution_licences(result_sbom)
    contains_bsi_field(result_sbom, EXECUTABLE_EXTENSIONS, "executable", "executable", "non-executable")
    contains_bsi_field(result_sbom, EXECUTABLE_EXTENSIONS, "archive", "archive", "no archive")
    contains_bsi_field(result_sbom, EXECUTABLE_EXTENSIONS, "structured", "structured", "unstructured")
    component_filename(result_sbom)


if __name__ == "__main__":
    main()
