from pathlib import Path
import json
import zipfile

def create_diagnostic_zip(session, html_path, zip_path):
    zip_path = Path(zip_path)
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(session)
    # Preserve imported log text in the package; user should review for secrets before sharing.
    with zipfile.ZipFile(str(zip_path), "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(str(html_path), arcname="report.html")
        archive.writestr("diagnostic.json", json.dumps(payload, ensure_ascii=False, indent=2))
        archive.writestr("README.txt",
            "BugSnapshot diagnostic package\n"
            "Review all files for passwords, tokens, personal information and private paths before sharing.\n"
            "Events close in time to a fault are not necessarily its cause.\n")
    return zip_path
