from pathlib import Path

p = Path("index.html")
text = p.read_text(encoding="utf-8")

start = text.find("function escHtml(s)")
end = text.find("function logMsg(msg, cls)")
if start == -1 or end == -1:
    raise SystemExit("Marker escHtml/logMsg tidak dijumpai.")

fixed_fn = (
    "function escHtml(s) {\n"
    "      var d = document.createElement('div');\n"
    "      d.textContent = String(s == null ? '' : s);\n"
    "      return d.innerHTML.replace(/\"/g, '&quot;').replace(/'/g, '&#39;');\n"
    "    }\n\n    "
)

p.write_text(text[:start] + fixed_fn + text[end:], encoding="utf-8")
print("OK: escHtml berjaya dibaiki.")