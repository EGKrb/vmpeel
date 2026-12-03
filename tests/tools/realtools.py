"""The real packers and obfuscators, where this machine has them, for the tests:

  * Obfuscar (%VMPFUSE_OBFUSCAR%: its obfuscar.console / GlobalTools.dll, built from its sources):
        obfuscar(assembly, out_dir, names="plain"|"unicode"|"korean", hide_strings=True) -> the obfuscated assembly
  * PyInstaller (%VMPFUSE_PYINSTALLER%: its source tree, run by %VMPFUSE_PYINSTALLER_PYTHON%, a Python that has its
    dependencies):
        pyinstaller(script, out_dir, onefile=True) -> the frozen program
  * ConfuserEx 1.0 (%VMPFUSE_CONFUSEREX%: its Confuser.CLI.exe, built from its sources with its dnlib submodule):
        confuserex(assembly, out_dir, {protection id: {argument: value}}) -> the protected assembly
  * javascript-obfuscator (%VMPFUSE_JSOBFUSCATOR%: its bin/javascript-obfuscator, built from its sources):
        jsobfuscate(script, out, {--option: value}) -> the obfuscated script
  * ProGuard (its lib/proguard.jar, built from its sources with its Gradle wrapper, run on a JDK with jmods):
        proguard(injar, outjar, [options]) -> the shrunk / optimized / renamed jar
  * PyInstaller 5 (its source tree, for a CPython 3.12 built from its sources, with tinyaes_cng/tinyaes.c built
    for that Python in place of the tinyaes extension, which is not installed here):
        pyinstaller5(script, out_dir, key="...") -> the frozen program, its modules encrypted (--key)
  * the Windows Script Encoder (the Scripting.Encoder COM object of scrrun.dll):
        script_encode(text, ext) -> the encoded script (VBScript.Encode / JScript.Encode)

The paths `setup` finds are kept in tests/.cache/realtools.json; the tests that need a tool skip without it.

    python realtools.py setup --obfuscar <its sources> --pyinstaller <its sources> --python <a Python with its deps>
                              --confuserex <its sources> [--dnlib <dir | archive URL>] --jsobfuscator <its .zip / dir>
                              --proguard <its sources> --proguard-jdk <a JDK 21>
                              --pyinstaller5 <PyInstaller 5.13 sources> --python-src <CPython 3.12 sources>
                              --pyi5-deps <site-packages with setuptools < 80> --pyi5-deps <site-packages with the rest>
    python realtools.py obfuscar <assembly> <out dir> [plain|unicode|korean]
    python realtools.py pyinstaller <script.py> <out dir>
    python realtools.py encode <file.vbs|file.js> <out file>
"""

import os
import shutil
import subprocess
import sys


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONFIG = os.path.join(ROOT, "tests", ".cache", "realtools.json")
BAML_STUB = {
    "BamlDocument.cs": "using System.Collections.Generic;\nnamespace ICSharpCode.BamlDecompiler.Baml\n{\n"
                       "    public class BamlDocument : List<BamlRecord> { }\n}\n",
    "BamlRecords.cs": "namespace ICSharpCode.BamlDecompiler.Baml\n{\n    public abstract class BamlRecord { }\n"
                      "    public class TypeInfoRecord : BamlRecord { public string TypeFullName { get; set; } }\n}\n",
    "BamlReader.cs": "using System;\nusing System.IO;\nusing System.Threading;\nnamespace ICSharpCode.BamlDecompiler.Baml\n"
                     "{\n    public static class BamlReader\n    {\n        public static BamlDocument ReadDocument(Stream s, "
                     "CancellationToken t) => throw new ArgumentException(\"BAML is not supported in this build\");\n"
                     "    }\n}\n",
    "BamlWriter.cs": "namespace ICSharpCode.BamlDecompiler.Baml { }\n",
}


def _config():
    import json
    try:
        with open(CONFIG) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def setup(obfuscar_src=None, pyinstaller_src=None, python=None, confuserex_src=None, dnlib=None,
          jsobfuscator_src=None):
    """Obfuscar built from its sources (a copy, in tests/.cache/realtools: its ILSpy submodule, which a source
    archive lacks, stubbed - it only reads WPF's BAML), PyInstaller's source tree and a Python with its
    dependencies recorded in tests/.cache/realtools.json"""
    import json
    cfg = _config()
    if obfuscar_src:
        work = os.path.join(ROOT, "tests", ".cache", "realtools", "obfuscar")
        if os.path.isdir(work):
            shutil.rmtree(work)
        shutil.copytree(obfuscar_src, work, ignore=shutil.ignore_patterns("bin", "obj", ".git"))
        baml = os.path.join(work, "ThirdParty", "ILSpy", "ICSharpCode.BamlDecompiler", "BAML")
        if not os.path.isfile(os.path.join(baml, "BamlReader.cs")):
            os.makedirs(baml, exist_ok=True)
            for name, text in BAML_STUB.items():
                with open(os.path.join(baml, name), "w") as f:
                    f.write(text)
        # the .NET Framework build: the one whose output references mscorlib, as the assemblies it obfuscates
        r = subprocess.run(["dotnet", "build", os.path.join(work, "src", "Console", "Obfuscar.Console.csproj"),
                            "-c", "Release", "-p:DisableGitVersionTask=true", "-nologo"],
                           capture_output=True, text=True, timeout=1800)
        exe = os.path.join(work, "src", "Console", "bin", "Release", "net462", "Obfuscar.Console.exe")
        if not os.path.isfile(exe):
            raise RuntimeError("Obfuscar did not build:\n" + r.stdout[-3000:])
        cfg["obfuscar"] = exe
    if pyinstaller_src:
        cfg["pyinstaller"] = os.path.abspath(pyinstaller_src)
        cfg["pyinstaller_python"] = python or sys.executable
    if confuserex_src:
        cfg["confuserex"] = setup_confuserex(confuserex_src, dnlib)
    if jsobfuscator_src:
        cfg["jsobfuscator"] = setup_jsobfuscator(jsobfuscator_src)
    os.makedirs(os.path.dirname(CONFIG), exist_ok=True)
    with open(CONFIG, "w") as f:
        json.dump(cfg, f, indent=1)
    return cfg


DNLIB_ARCHIVE = "https://codeload.github.com/yck1509/dnlib/zip/refs/heads/master"
MSBUILD = r"C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"


def setup_confuserex(src, dnlib=None):
    """ConfuserEx (yck1509's 1.0) built from its sources into tests/.cache/realtools/confuserex: its dnlib submodule
    (which a source archive lacks) from `dnlib` - a directory, or the fork's archive downloaded -, the version file
    its pre-build step makes from git written from its template, built for the installed .NET Framework 4.8.1"""
    import glob
    import io
    import urllib.request
    import zipfile
    work = os.path.join(ROOT, "tests", ".cache", "realtools", "confuserex")
    if os.path.isdir(work):
        shutil.rmtree(work)
    shutil.copytree(src, work, ignore=shutil.ignore_patterns("bin", "obj", ".git", "Release", "Debug"))
    target = os.path.join(work, "dnlib")
    if os.path.isdir(target):
        shutil.rmtree(target)
    if dnlib and os.path.isdir(dnlib):
        shutil.copytree(dnlib, target)
    else:
        with urllib.request.urlopen(dnlib or DNLIB_ARCHIVE, timeout=300) as r:
            z = zipfile.ZipFile(io.BytesIO(r.read()))
        top = z.namelist()[0].split("/")[0]
        z.extractall(os.path.join(work, "_dnlib"))
        shutil.move(os.path.join(work, "_dnlib", top), target)
    with open(os.path.join(work, "GlobalAssemblyInfo.Template.cs"), encoding="utf-8-sig") as f:
        text = f.read().replace("{{VER}}", "1.0.0.0").replace("{{TAG}}", "v1.0.0")
    with open(os.path.join(work, "GlobalAssemblyInfo.cs"), "w", encoding="utf-8") as f:
        f.write(text)
    core = os.path.join(work, "Confuser.Core", "Confuser.Core.csproj")
    with open(core, encoding="utf-8-sig") as f:
        lines = [ln for ln in f if "UpdateVersion" not in ln]
    with open(core, "w", encoding="utf-8") as f:
        f.writelines(lines)
    msbuild = MSBUILD if os.path.isfile(MSBUILD) else (glob.glob(
        r"C:\Program Files\Microsoft Visual Studio\*\*\MSBuild\Current\Bin\MSBuild.exe") or ["msbuild"])[0]
    r = subprocess.run([msbuild, os.path.join(work, "Confuser.CLI", "Confuser.CLI.csproj"), "-nologo", "-v:m",
                        "-p:Configuration=Release", "-p:TargetFrameworkVersion=v4.8.1", "-p:RestorePackages=false"],
                       capture_output=True, text=True, timeout=1800)
    exe = os.path.join(work, "Release", "bin", "Confuser.CLI.exe")
    if not os.path.isfile(exe):
        raise RuntimeError("ConfuserEx did not build:\n" + r.stdout[-3000:])
    return exe


def setup_jsobfuscator(src):
    """javascript-obfuscator built from its sources (a directory or a .zip of them) into
    tests/.cache/realtools/jsobfuscator: npm install without the packages' install scripts, then its webpack build
    for node; returns its CLI script"""
    import zipfile
    work = os.path.join(ROOT, "tests", ".cache", "realtools", "jsobfuscator")
    if os.path.isdir(work):
        shutil.rmtree(work)
    if src.lower().endswith(".zip"):
        with zipfile.ZipFile(src) as z:
            top = z.namelist()[0].split("/")[0]
            z.extractall(os.path.dirname(work))
        os.replace(os.path.join(os.path.dirname(work), top), work)
    else:
        shutil.copytree(src, work, ignore=shutil.ignore_patterns("node_modules", "dist", ".git"))
    npm = shutil.which("npm.cmd") or shutil.which("npm") or "npm"
    npx = shutil.which("npx.cmd") or shutil.which("npx") or "npx"
    r = subprocess.run([npm, "install", "--ignore-scripts", "--no-audit", "--no-fund", "--legacy-peer-deps"], cwd=work, capture_output=True,
                       text=True, timeout=1800)
    if r.returncode:
        raise RuntimeError("npm install failed:\n" + r.stdout[-2000:] + r.stderr[-2000:])
    # its node build without the lint and type-check plugins (they do not change the output; npm's layout of the
    # packages they need differs from the yarn lockfile's, which npm does not read)
    with open(os.path.join(work, "webpack", "webpack.node.config.js"), encoding="utf-8") as f:
        config = f.read()
    import re
    config = re.sub(r"\n\s*new ForkTsCheckerWebpackPlugin\(\{.*?\}\),", "", config, flags=re.S)
    config = re.sub(r"\n\s*new ESLintPlugin\(\{.*?\}\),", "", config, flags=re.S)
    config = re.sub(r"\n\s*new ForkTsCheckerNotifierWebpackPlugin\(\{.*?\}\)", "", config, flags=re.S)
    config = re.sub(r"const (ForkTsCheckerWebpackPlugin|ForkTsCheckerNotifierWebpackPlugin|ESLintPlugin) = require\([^)]*\);\n",
                    "", config)
    with open(os.path.join(work, "webpack", "vmpfuse.node.config.js"), "w", encoding="utf-8") as f:
        f.write(config)
    r = subprocess.run([npx, "webpack", "--config", "./webpack/vmpfuse.node.config.js", "--mode", "production"],
                       cwd=work, capture_output=True, text=True, timeout=1800)
    cli = os.path.join(work, "bin", "javascript-obfuscator")
    if not os.path.isfile(os.path.join(work, "dist", "index.cli.js")):
        raise RuntimeError("javascript-obfuscator did not build:\n" + r.stdout[-3000:] + r.stderr[-2000:])
    return cli


def jsobfuscator_command():
    p = os.environ.get("VMPFUSE_JSOBFUSCATOR") or _config().get("jsobfuscator")
    node = shutil.which("node")
    return [node, p] if p and node and os.path.isfile(p) else None


def jsobfuscate(script, out, options):
    """the script through javascript-obfuscator's CLI with these options ({--option: value})"""
    cmd = jsobfuscator_command()
    if cmd is None:
        raise RuntimeError("javascript-obfuscator is not set up (realtools.py setup --jsobfuscator <src>)")
    args = []
    for k, v in options.items():
        args += [k, str(v).lower() if isinstance(v, bool) else str(v)]
    r = subprocess.run(cmd + [script, "--output", out] + args, capture_output=True, text=True, timeout=600)
    if not os.path.isfile(out):
        raise RuntimeError(f"javascript-obfuscator failed: {r.stdout[-2000:]} {r.stderr[-2000:]}")
    return out


def confuserex_command():
    p = os.environ.get("VMPFUSE_CONFUSEREX") or _config().get("confuserex")
    return [p] if p and os.path.isfile(p) else None


def confuserex(assembly, out_dir, protections):
    """the assembly protected by ConfuserEx: protections = {id: {argument: value}} (ids: "constants", "ctrl flow",
    "anti tamper", "rename", "anti debug", "ref proxy", ...)"""
    cmd = confuserex_command()
    if cmd is None:
        raise RuntimeError("ConfuserEx is not set up (realtools.py setup --confuserex <src>)")
    out_dir = os.path.abspath(out_dir)
    in_dir = os.path.join(out_dir, "in")
    os.makedirs(in_dir, exist_ok=True)
    shutil.copy(assembly, in_dir)
    rules = []
    for pid, args in protections.items():
        a = "".join(f'<argument name="{k}" value="{v}" />' for k, v in (args or {}).items())
        rules.append(f'    <protection id="{pid}">{a}</protection>')
    xml = (f'<project outputDir="{os.path.join(out_dir, "out")}" baseDir="{in_dir}" '
           'xmlns="http://confuser.codeplex.com">\n  <rule pattern="true" inherit="false">\n' + "\n".join(rules) +
           f'\n  </rule>\n  <module path="{os.path.basename(assembly)}" />\n</project>\n')
    proj = os.path.join(out_dir, "project.crproj")
    with open(proj, "w", encoding="utf-8") as f:
        f.write(xml)
    # (Confuser.CLI now and then never finishes - its anti-tamper, with some random seeds -: a new run, new seed)
    for attempt in range(3):
        try:
            r = subprocess.run(cmd + ["-n", proj], capture_output=True, text=True, timeout=180)
            break
        except subprocess.TimeoutExpired:
            if attempt == 2:
                raise
    result = os.path.join(out_dir, "out", os.path.basename(assembly))
    if not os.path.isfile(result):
        raise RuntimeError(f"ConfuserEx failed: {r.stdout[-3000:]} {r.stderr[-2000:]}")
    return result


def obfuscar_command():
    p = os.environ.get("VMPFUSE_OBFUSCAR") or _config().get("obfuscar")
    if not p or not os.path.isfile(p):
        return None
    return ["dotnet", p] if p.lower().endswith(".dll") else [p]


def obfuscar(assembly, out_dir, names="plain", hide_strings=True):
    cmd = obfuscar_command()
    if cmd is None:
        raise RuntimeError("VMPFUSE_OBFUSCAR is not set")
    out_dir = os.path.abspath(out_dir)
    in_dir = os.path.join(out_dir, "in")
    os.makedirs(in_dir, exist_ok=True)
    shutil.copy(assembly, in_dir)
    out = os.path.join(out_dir, "out")
    framework = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Microsoft.NET", "Framework64", "v4.0.30319")
    xml = f"""<?xml version='1.0'?>
<Obfuscator>
  <Var name="InPath" value="{in_dir}" />
  <Var name="OutPath" value="{out}" />
  <Var name="KeepPublicApi" value="false" />
  <Var name="HidePrivateApi" value="true" />
  <Var name="HideStrings" value="{'true' if hide_strings else 'false'}" />
  <Var name="UseUnicodeNames" value="{'true' if names == 'unicode' else 'false'}" />
  <Var name="UseKoreanNames" value="{'true' if names == 'korean' else 'false'}" />
  <AssemblySearchPath path="{framework}" />
  <Module file="{os.path.join(in_dir, os.path.basename(assembly))}" />
</Obfuscator>
"""
    cfg = os.path.join(out_dir, "obfuscar.xml")
    with open(cfg, "w", encoding="utf-8") as f:
        f.write(xml)
    r = subprocess.run(cmd + [cfg], capture_output=True, text=True, timeout=600)
    result = os.path.join(out, os.path.basename(assembly))
    if not os.path.isfile(result):
        raise RuntimeError(f"Obfuscar failed: {r.stdout[-2000:]} {r.stderr[-2000:]}")
    return result


def pyinstaller_paths():
    cfg = _config()
    return (os.environ.get("VMPFUSE_PYINSTALLER") or cfg.get("pyinstaller"),
            os.environ.get("VMPFUSE_PYINSTALLER_PYTHON") or cfg.get("pyinstaller_python"))


def pyinstaller_available():
    src, py = pyinstaller_paths()
    return bool(src and py and os.path.isdir(os.path.join(src, "PyInstaller")) and os.path.isfile(py))


def pyinstaller(script, out_dir, onefile=True, extra=()):
    src, py = pyinstaller_paths()
    env = dict(os.environ, PYTHONPATH=src)
    name = os.path.splitext(os.path.basename(script))[0]
    cmd = [py, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN",
           "--distpath", os.path.join(out_dir, "dist"), "--workpath", os.path.join(out_dir, "build"),
           "--specpath", out_dir] + (["--onefile"] if onefile else []) + list(extra) + [script]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1200)
    exe = os.path.join(out_dir, "dist", name + ".exe") if onefile else \
        os.path.join(out_dir, "dist", name, name + ".exe")
    if not os.path.isfile(exe):
        raise RuntimeError(f"PyInstaller failed: {r.stdout[-3000:]} {r.stderr[-3000:]}")
    return exe


def setup_proguard(src, java_home=None):
    """ProGuard built from its sources (a copy, in tests/.cache/realtools/proguard) with its Gradle wrapper (which
    fetches Gradle and the dependencies from Maven Central), under `java_home` (a JDK Gradle supports): lib/proguard.jar"""
    work = os.path.join(ROOT, "tests", ".cache", "realtools", "proguard")
    jar = os.path.join(work, "lib", "proguard.jar")
    if os.path.isfile(jar):
        return jar
    if not os.path.isdir(work):
        shutil.copytree(src, work, ignore=shutil.ignore_patterns(".gradle", "build", ".git"))
    env = dict(os.environ)
    if java_home:
        env["JAVA_HOME"] = java_home
    with open(os.path.join(work, "build.log"), "w") as log:
        subprocess.run(["cmd", "/c", os.path.join(work, "gradlew.bat"), ":proguard-app:shadowJar", "--no-daemon"],
                       cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=3600)
    if not os.path.isfile(jar):
        raise RuntimeError("ProGuard did not build: see " + os.path.join(work, "build.log"))
    return jar


def proguard_command():
    p = _config().get("proguard")
    return p if p and os.path.isfile(p) else None


def proguard(injar, outjar, options=(), keep_main=True):
    """the jar processed by ProGuard (shrinking, optimization, obfuscation unless options say otherwise), the main
    classes (with a `main`) kept by name; the Java runtime as its library"""
    jar = proguard_command()
    if jar is None:
        raise RuntimeError("ProGuard is not set up (realtools.py setup --proguard <src> --proguard-jdk <JDK>)")
    jdk = _config().get("proguard_jdk") or os.environ.get("JAVA_HOME", "")
    java = os.path.join(jdk, "bin", "java.exe")
    jmods = os.path.join(jdk, "jmods", "java.base.jmod")
    cfg = [f'-injars "{os.path.abspath(injar)}"', f'-outjars "{os.path.abspath(outjar)}"',
           f'-libraryjars "{jmods}"(!**.jar;!module-info.class)', "-dontwarn"]
    if keep_main:
        cfg.append("-keep public class * { public static void main(java.lang.String[]); }")
    cfg += list(options)
    pro = os.path.splitext(os.path.abspath(outjar))[0] + ".pro"
    with open(pro, "w") as f:
        f.write("\n".join(cfg) + "\n")
    if os.path.isfile(outjar):
        os.remove(outjar)
    r = subprocess.run([java, "-jar", jar, "@" + pro], capture_output=True, text=True, timeout=600)
    if not os.path.isfile(outjar):
        raise RuntimeError(f"ProGuard failed: {r.stdout[-3000:]} {r.stderr[-3000:]}")
    return outjar


PYI5_DEPS = ("altgraph", "pefile.py", "peutils.py", "ordlookup", "win32ctypes", "_pyinstaller_hooks_contrib",
             "pyinstaller_hooks_contrib-*.dist-info", "pkg_resources", "setuptools", "_distutils_hack", "packaging")


def setup_python(src):
    """CPython built from its sources (a copy, in tests/.cache/realtools/python<major><minor>) with PCbuild/build.bat
    and the externals it fetches. Two of its build steps run the machine's newest Python on scripts of the copy: the
    opcode table's (SourceFileLoader.load_module, gone since 3.12) is ported to exec_module, and the SBOM's (it needs
    a git checkout; it is metadata only) is skipped. Returns its python.exe"""
    import re
    with open(os.path.join(src, "Include", "patchlevel.h")) as f:
        m = re.search(r'#define PY_VERSION\s+"(\d+)\.(\d+)', f.read())
    work = os.path.join(ROOT, "tests", ".cache", "realtools", f"python{m.group(1)}{m.group(2)}")
    exe = os.path.join(work, "PCbuild", "amd64", "python.exe")
    if os.path.isfile(exe):
        return exe
    if not os.path.isdir(work):
        shutil.copytree(src, work)
    p = os.path.join(work, "Python", "makeopcodetargets.py")
    if os.path.isfile(p):
        with open(p) as f:
            s = f.read()
        s = s.replace("    return SourceFileLoader(modname, modpath).load_module()",
                      "    import importlib.util\n"
                      "    spec = importlib.util.spec_from_loader(modname, SourceFileLoader(modname, modpath))\n"
                      "    module = importlib.util.module_from_spec(spec)\n"
                      "    spec.loader.exec_module(module)\n"
                      "    return module")
        with open(p, "w") as f:
            f.write(s)
    p = os.path.join(work, "PCbuild", "regen.targets")
    with open(p) as f:
        s = f.read()
    s = s.replace("""<Exec Command='$(PythonForBuild) "$(PySourcePath)Tools\\build\\generate_sbom.py"'/>""",
                  """<Message Text="SBOM regeneration skipped (source tarball copy)" Importance="high" />""")
    with open(p, "w") as f:
        f.write(s)
    with open(os.path.join(work, "build.log"), "w") as log:
        subprocess.run(["cmd", "/c", os.path.join(work, "PCbuild", "build.bat"), "-p", "x64", "-c", "Release",
                        "--no-tkinter"], cwd=work, stdout=log, stderr=subprocess.STDOUT, timeout=3600)
    if not os.path.isfile(exe):
        raise RuntimeError("CPython did not build: see " + os.path.join(work, "build.log"))
    return exe


def setup_pyinstaller5(src, python, deps):
    """PyInstaller < 6 (its source tree `src`) for `python`, in a directory of its own put on PYTHONPATH
    (tests/.cache/realtools/pyinstaller5): its package, its pure-Python dependencies copied from the site-packages
    directories `deps` (the first that has each: PYI5_DEPS - pkg_resources, which setuptools >= 80 lacks, from an
    older setuptools), and tests/tools/tinyaes_cng/tinyaes.c built for the tinyaes extension its encryption imports."""
    import glob
    work = os.path.join(ROOT, "tests", ".cache", "realtools", "pyinstaller5")
    if os.path.isdir(work):
        shutil.rmtree(work)
    os.makedirs(work)
    shutil.copytree(os.path.join(src, "PyInstaller"), os.path.join(work, "PyInstaller"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    # the metadata an install leaves (its __init__ reads its version from it when there is no setup.py beside it)
    import re
    with open(os.path.join(src, "PyInstaller", "__init__.py")) as f:
        version = re.search(r"__version__ = '([^']+)'", f.read()).group(1)
    info = os.path.join(work, f"pyinstaller-{version}.dist-info")
    os.makedirs(info)
    with open(os.path.join(info, "METADATA"), "w") as f:
        f.write(f"Metadata-Version: 2.1\nName: pyinstaller\nVersion: {version}\n")
    with open(os.path.join(info, "entry_points.txt"), "w") as f:
        f.write("[console_scripts]\npyinstaller = PyInstaller.__main__:run\n")
    missing = []
    for pattern in PYI5_DEPS:
        for d in deps:
            hits = glob.glob(os.path.join(d, pattern))
            if hits:
                for h in hits:
                    dst = os.path.join(work, os.path.basename(h))
                    if os.path.isdir(h):
                        shutil.copytree(h, dst, ignore=shutil.ignore_patterns("__pycache__"))
                    else:
                        shutil.copyfile(h, dst)
                break
        else:
            missing.append(pattern)
    if missing:
        raise RuntimeError("PyInstaller 5's dependencies not found: " + ", ".join(missing))
    build_tinyaes(python, work)
    # Python >= 3.12 has no distutils, which PyInstaller 5 imports: setuptools' copy, as its .pth would alias it
    # (a .pth is read from site-packages only, not from PYTHONPATH)
    shutil.copytree(os.path.join(work, "setuptools", "_distutils"), os.path.join(work, "distutils"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    r = subprocess.run([python, "-c", "import PyInstaller, tinyaes, pkg_resources; print(PyInstaller.__version__)"],
                       env=dict(os.environ, PYTHONPATH=work), capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("PyInstaller 5 does not import: " + r.stderr[-2000:])
    return work


VCVARS = r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"


def build_tinyaes(python, out_dir):
    """tests/tools/tinyaes_cng/tinyaes.c (tinyaes's interface on CNG's AES) built with MSVC for `python` (a CPython
    built in its source tree: PCbuild/amd64): out_dir/tinyaes.pyd"""
    pcbuild = os.path.dirname(os.path.abspath(python))
    tree = os.path.dirname(os.path.dirname(pcbuild))
    src = os.path.join(ROOT, "tests", "tools", "tinyaes_cng", "tinyaes.c")
    out_dir = os.path.abspath(out_dir)
    pyd = os.path.join(out_dir, "tinyaes.pyd")
    obj = os.path.join(out_dir, "tinyaes.obj")
    bat = os.path.join(out_dir, "build_tinyaes.bat")
    with open(bat, "w") as f:
        f.write(f'@call "{VCVARS}" >nul\r\n'
                f'cl /nologo /O2 /LD /I"{os.path.join(tree, "Include")}" /I"{os.path.join(tree, "PC")}" "{src}" '
                f'/Fo"{obj}" /Fe"{pyd}" /link /LIBPATH:"{pcbuild}" bcrypt.lib\r\n')
    r = subprocess.run(["cmd", "/c", bat], capture_output=True, text=True, timeout=600)
    os.remove(bat)
    for ext in (".obj", ".lib", ".exp"):
        if os.path.isfile(os.path.join(out_dir, "tinyaes" + ext)):
            os.remove(os.path.join(out_dir, "tinyaes" + ext))
    if not os.path.isfile(pyd):
        raise RuntimeError("tinyaes.c did not build: " + r.stdout[-2000:] + r.stderr[-2000:])
    return pyd


def pyinstaller5_paths():
    cfg = _config()
    return cfg.get("pyinstaller5"), cfg.get("pyinstaller5_python")


def pyinstaller5_available():
    site, py = pyinstaller5_paths()
    return bool(site and py and os.path.isdir(os.path.join(site, "PyInstaller")) and os.path.isfile(py))


def pyinstaller5(script, out_dir, key=None, onefile=True):
    """the frozen program PyInstaller 5 makes (its modules encrypted with `key`: --key)"""
    site, py = pyinstaller5_paths()
    env = dict(os.environ, PYTHONPATH=site)
    env.pop("PYTHONHOME", None)
    name = os.path.splitext(os.path.basename(script))[0]
    cmd = [py, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN",
           "--distpath", os.path.join(out_dir, "dist"), "--workpath", os.path.join(out_dir, "build"),
           "--specpath", out_dir] + (["--onefile"] if onefile else []) + (["--key", key] if key else []) + [script]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1200)
    exe = os.path.join(out_dir, "dist", name + ".exe") if onefile else \
        os.path.join(out_dir, "dist", name, name + ".exe")
    if not os.path.isfile(exe):
        raise RuntimeError(f"PyInstaller 5 failed: {r.stdout[-3000:]} {r.stderr[-3000:]}")
    return exe


def script_encode(text, ext):
    """the Windows Script Encoder's output for a script (scrrun.dll's Scripting.Encoder, through PowerShell)"""
    import base64
    ps = ("$t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
          base64.b64encode(text.encode("utf-8")).decode() + "'));"
          "$e = New-Object -ComObject Scripting.Encoder;"
          f"$o = $e.EncodeScriptFile('{ext}', $t, 0, '');"
          "[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($o)))")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True,
                       text=True, timeout=120)
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError(f"Scripting.Encoder failed: {r.stderr[-1000:]}")
    return base64.b64decode(r.stdout.strip()).decode("utf-8").rstrip("\0")  # the COM string's terminator


if __name__ == "__main__":
    if sys.argv[1] == "setup":
        # python realtools.py setup [--obfuscar <src>] [--pyinstaller <src> [--python <python with its deps>]]
        import argparse
        ap = argparse.ArgumentParser()
        ap.add_argument("cmd")
        ap.add_argument("--obfuscar")
        ap.add_argument("--pyinstaller")
        ap.add_argument("--python")
        ap.add_argument("--confuserex")
        ap.add_argument("--dnlib", help="its dnlib submodule (a directory or an archive URL; default: the fork's)")
        ap.add_argument("--jsobfuscator", help="javascript-obfuscator's sources (a directory or its .zip)")
        ap.add_argument("--proguard", help="ProGuard's sources")
        ap.add_argument("--proguard-jdk", help="the JDK its Gradle build and its runs use (with jmods)")
        ap.add_argument("--pyinstaller5", help="PyInstaller < 6's sources (encryption: --key)")
        ap.add_argument("--python-src", help="CPython's sources, built for --pyinstaller5")
        ap.add_argument("--pyi5-deps", action="append", default=[],
                        help="a site-packages directory to take PyInstaller 5's pure-Python dependencies from")
        a = ap.parse_args()
        cfg = setup(a.obfuscar, a.pyinstaller, a.python, a.confuserex, a.dnlib, a.jsobfuscator)
        if a.proguard:
            import json
            cfg["proguard_jdk"] = a.proguard_jdk
            cfg["proguard"] = setup_proguard(a.proguard, a.proguard_jdk)
            with open(CONFIG, "w") as f:
                json.dump(cfg, f, indent=1)
        if a.pyinstaller5:
            import json
            py = setup_python(a.python_src)
            cfg["pyinstaller5_python"] = py
            cfg["pyinstaller5"] = setup_pyinstaller5(a.pyinstaller5, py, a.pyi5_deps)
            with open(CONFIG, "w") as f:
                json.dump(cfg, f, indent=1)
        print(cfg)
    elif sys.argv[1] == "obfuscar":
        print(obfuscar(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "plain"))
    elif sys.argv[1] == "pyinstaller":
        print(pyinstaller(sys.argv[2], sys.argv[3]))
    elif sys.argv[1] == "encode":
        with open(sys.argv[2], encoding="utf-8") as f:
            out = script_encode(f.read(), os.path.splitext(sys.argv[2])[1])
        with open(sys.argv[3], "w", encoding="utf-8", newline="") as f:
            f.write(out)
