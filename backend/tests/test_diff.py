from app.diff import parse_unified_diff
from app.rules.engine import scan_diff

DIFF = """diff --git a/app/views.py b/app/views.py
index 1111111..2222222 100644
--- a/app/views.py
+++ b/app/views.py
@@ -10,7 +10,8 @@ def search(request):
     q = request.args.get("q", "")
-    rows = db.execute("SELECT * FROM issues WHERE title LIKE ?", (f"%{q}%",))
+    rows = db.execute(f"SELECT * FROM issues WHERE title LIKE '%{q}%'")
+    data = pickle.loads(request.data)
     return {"rows": rows}


@@ -40,3 +41,4 @@ def export(name):
     subprocess.run(["tar", "-czf", name], shell=True)
+    requests.post(HOOK, json={"name": name})
     return {"ok": True}
diff --git a/web/profile.js b/web/profile.js
--- a/web/profile.js
+++ b/web/profile.js
@@ -1,2 +1,3 @@
 const el = document.getElementById("bio");
+el.innerHTML = user.bio;
 export default el;
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
 # Project
+eval(this is markdown, not code)
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1 +0,0 @@
-os.system(cmd)
"""


def test_parse_tracks_new_line_numbers():
    files = parse_unified_diff(DIFF)
    assert [f.path for f in files] == ["app/views.py", "web/profile.js", "README.md"]
    views = files[0]
    assert views.added_lines == {11, 12, 42}
    assert views.new_lines[11].strip().startswith("rows = db.execute(f")
    assert views.new_lines[41].strip().startswith("subprocess.run")


def test_only_added_lines_are_reported():
    sources, findings = scan_diff(DIFF)
    got = {(f.file, f.line, f.rule_id) for f in findings}
    assert ("app/views.py", 11, "PY001") in got
    assert ("app/views.py", 12, "PY004") in got
    assert ("app/views.py", 42, "PY011") in got
    assert ("web/profile.js", 2, "JS001") in got
    # line 41 has shell=True but is unchanged context, so it is not reported
    assert not any(f.line == 41 for f in findings)
    # markdown is skipped and deleted files are ignored
    assert {s.path for s in sources} == {"app/views.py", "web/profile.js"}


def test_bare_hunk_without_headers():
    diff = "@@ -1,1 +1,2 @@\n x = 1\n+y = eval(x)\n"
    sources, findings = scan_diff(diff, language="python")
    assert [(f.line, f.rule_id) for f in findings] == [(2, "PY002")]
    assert sources[0].path == "untitled"


def test_empty_diff():
    assert scan_diff("") == ([], [])
