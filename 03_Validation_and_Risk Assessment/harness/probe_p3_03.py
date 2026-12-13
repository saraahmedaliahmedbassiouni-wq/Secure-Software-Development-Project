import importlib.util, io, os, re, sys, tempfile

target, mode = os.path.abspath(sys.argv[1]), sys.argv[2]
password = "SaraPass!2026"
os.environ["SECRET_KEY"] = "probe-only-secret-0123456789-abcdefghijklmnop"
if mode == "patched":
    password = "Sara_Probe_Password_2026!"
    for user in ("ADMIN", "MAYA", "OMAR", "SARA"):
        os.environ[f"CYBERRANGE_{user}_PASSWORD"] = f"{user.title()}_Probe_Password_2026!"

spec = importlib.util.spec_from_file_location("target_app", os.path.join(target, "app.py"))
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

tmp = tempfile.mkdtemp()
uploads = os.path.join(tmp, "uploads")
os.makedirs(uploads)
mod.app.config.update(TESTING=True, DATABASE=os.path.join(tmp, "db.sqlite"),
                      UPLOAD_FOLDER=uploads, SESSION_COOKIE_SECURE=False)
with mod.app.app_context():
    mod.setup()
client = mod.app.test_client()

def csrf(path):
    m = re.search(rb'name="_csrf_token" value="([^"]+)"', client.get(path).data)
    return {"_csrf_token": m.group(1).decode()} if m else {}

client.post("/login", data={"identity": "sara", "password": password, **csrf("/login")})
r = client.post("/manage/new", content_type="multipart/form-data", data={
    "title": "probe", "category": "test", "description": "probe", "points": "1",
    "flag": "flag{probe}", "hint": "", **csrf("/manage/new"),
    "file": (io.BytesIO(b"harmless proof"), "../upload-poc.txt")})

escaped = os.path.exists(os.path.join(tmp, "upload-poc.txt"))
print("HTTP", r.status_code)
print("files inside uploads:", os.listdir(uploads))
print("file written OUTSIDE uploads:", escaped)
