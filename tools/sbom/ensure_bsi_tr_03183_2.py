import json
import sys
from pathlib import Path
import hashlib
import zipfile
import io

EXECUTABLE_EXTENSIONS = (".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".bat", ".sh", ".ps1")
ARCHIVE_EXTENSIONS = (".jar", ".war", ".ear", ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".whl",
                      ".deb", ".rpm", ".nupkg")
STRUCTURED_EXTENSIONS = ARCHIVE_EXTENSIONS + (".json", ".xml", ".yaml", ".yml", ".toml", ".class", ".elf", ".exe",
                                              ".dll", ".so", ".dylib")

def load_sbom(trivy_sbom: Path) -> dict:
    with open(trivy_sbom, "r") as sbom:
        return json.load(sbom)

def save_changes_to_sbom(result_sbom: Path, sbom: dict) -> None:
    with open(result_sbom, "w") as file:
        json.dump(sbom, file, indent=2)


# TODO: Correct email has to be added
def add_sbom_creator(sbom: dict) -> None:
    creator = {"company": "Voltfang GmbH", "name": "name", "email": "email@email.com"}

    if "supplier" not in sbom["metadata"]:
        sbom["metadata"]["supplier"] = creator


# Computing jar to sha-512 hash
def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# Reads the bytes of the file the path points to. The path is a chain of containers,
# e.g. ["jar/biz.aQute.launcher-7.5.0.jar", "biz.aQute.launcher.pre.jar"]
def read_by_path(archive: zipfile.ZipFile, parts: list[str]) -> bytes | None:
    names = set(archive.namelist())
    for end in range(1, len(parts) + 1):
        entry = "/".join(parts[:end])
        if entry not in names:
            continue

        # End doesn't have to be opened as a zip
        if end == len(parts):
            return archive.read(entry)

        # If it has issues, it uses the other hash that it was able to read
        try:
            # Has to use BytesIO since ZipFile needs a file like object and archive is only bytes
            with zipfile.ZipFile(io.BytesIO(archive.read(entry))) as inner:
                found = read_by_path(inner, parts[end:])
        except zipfile.BadZipFile:
            continue

        return found if found is not None else None
    return None


# Helper method that appends 512 hashes
def add_sha512(component: dict, digest: str) -> None:
    hashes = component.setdefault("hashes", [])

    if not any(hash.get("alg") == "SHA-512" for hash in hashes):
        hashes.append({"alg": "SHA-512", "content": digest})


# TODO Is only for the main jar not for each individually

# Adding the hash information to each component in the SBOM
def add_hash_to_sbom(sbom: dict, jar: Path):
    jar_digest = sha512_file(jar)

    # Add hash to the outer jar (e.g. openems-backend.jar)
    if sbom["metadata"]["component"]:
        add_sha512(sbom["metadata"]["component"], jar_digest)

    with zipfile.ZipFile(jar) as outer_jar:
        for component in sbom["components"]:
            if "properties" not in component:
                component["properties"] = []
            for property in component["properties"]:
                if "FilePath" in property["name"]:
                    jar_file_path = property["value"].strip("/").split("/")
                    # If the path starts with the outer jar path (e.g. openems-backend.jar)
                    if jar_file_path[0] == jar.name:
                        jar_file_path = jar_file_path[1:]

                        inner_jar_path = read_by_path(outer_jar, jar_file_path) if jar_file_path else None

                        if not jar_file_path:
                            digest = jar_digest
                        elif inner_jar_path is not None:
                            digest = hashlib.sha512(inner_jar_path).hexdigest()
                        else:
                            continue

                        add_sha512(component, digest)
                        break


# Can either be "declared" or "concluded". If no license information is available, it should be set to "concluded".
def distribution_licences(sbom: dict):
    # Add license to the outer jar (e.g. openems-backend.jar)
    if sbom["metadata"]["component"] and not sbom["metadata"]["component"].get("licenses"):
        sbom["metadata"]["component"]["licenses"] = [{"license": {"acknowledgement": "concluded"}}]

    components = sbom.get("components")
    if components:
        for component in components:
            if not component.get("licenses"):
                component["licenses"] = [{"license": {"acknowledgement": "concluded"}}]


# This method can be used for executable, archive, and structured data formats.
def contains_bsi_field(sbom: dict, file_extension: tuple[str, ...], bsi_field: str, bsi_value_true: str, bsi_value_false: str) -> None:
    property_name = f"bsi:component:{bsi_field}"

    # Adds bsi field with correct value if not already there
    def add_if_missing(component: dict, value: str) -> None:
        properties = component.setdefault("properties", [])
        if not any(property.get("name") == property_name for property in properties):
            properties.append({"name": property_name, "value": value})

    # Check if the main component is an application
    metadata = sbom.get("metadata")
    main_component = metadata.get("component")
    if main_component.get("type") == "application":
        add_if_missing(main_component, bsi_value_true)

    for component in sbom.get("components"):
        matches = component.get("name").endswith(tuple(file_extension))
        add_if_missing(component, bsi_value_true if matches else bsi_value_false)


def component_filename(sbom: dict):
    for component in sbom.get("components"):
        if "properties" not in component:
            component["properties"] = []

        file_property = next(
            (
                property for property in component["properties"]
                if property["name"] == "bsi:component:filename"
            ), None
        )

        # If there is already a filename with a value, it skips to the next component
        if file_property and file_property["value"]:
            continue

        filename = "No filename found"

        # Deriving the filename from the path
        for property in component["properties"]:
            if "FilePath" in property["name"]:
                filename = property["value"].split("/")[-1]
                break


        if file_property:
            file_property["value"] = filename
        else:
            component["properties"].append({"name": "bsi:component:filename", "value": filename})


def main():
    if len(sys.argv) != 4:
        print("Please enter as follows: python script.py <raw_sbom.json> <target.jar> <out_sbom.json>")
        sys.exit(1)

    trivy_sbom = Path(sys.argv[1])
    jar = Path(sys.argv[2])
    result_sbom = Path(sys.argv[3])

    sbom = load_sbom(trivy_sbom)

    add_sbom_creator(sbom)
    add_hash_to_sbom(sbom, jar)
    distribution_licences(sbom)
    contains_bsi_field(sbom, EXECUTABLE_EXTENSIONS, "executable", "executable", "non-executable")
    contains_bsi_field(sbom, ARCHIVE_EXTENSIONS, "archive", "archive", "no archive")
    contains_bsi_field(sbom, STRUCTURED_EXTENSIONS, "structured", "structured", "unstructured")
    component_filename(sbom)

    save_changes_to_sbom(result_sbom, sbom)


if __name__ == "__main__":
    main()
