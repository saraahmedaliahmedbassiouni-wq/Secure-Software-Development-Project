import os, tempfile
UPLOAD = tempfile.mkdtemp()
for fn in ["normal.txt", "../../app.py", "../secret.txt"]:
    resolved = os.path.realpath(os.path.join(UPLOAD, fn))
    inside = resolved.startswith(os.path.realpath(UPLOAD) + os.sep)
    print(f"{fn:20} -> inside_uploads={inside}  ({resolved})")
