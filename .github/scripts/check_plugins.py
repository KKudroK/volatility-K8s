"""Check this repository's plugins against the installed Volatility release."""

import ast
import importlib
import re
import subprocess
from pathlib import Path

import volatility3_code_analysis
from volatility3 import framework, plugins
from volatility3.framework import contexts
from volatility3.framework.configuration import requirements


FEATURE_SWITCHES = (
    "get-pods",
    "describe-pods",
    "container-process-tree",
    "pod-isolation",
    "effective-security-context",
    "pod-volumes",
    "pod-file-access",
    "recover-pod-files",
    "pod-network",
    "pod-sockets",
    "service-dns",
    "service-backends",
)


def main():
    root = Path("plugins").resolve()
    plugins.__path__.insert(0, str(root))
    modules = {}
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).with_suffix("").parts
        if path.name == "__init__.py":
            parts = parts[:-1]
        if not parts:
            continue
        module = importlib.import_module(".".join((plugins.__name__, *parts)))
        if Path(module.__file__).resolve() != path:
            raise RuntimeError(f"{path} resolved to {module.__file__}")
        modules[module.__name__] = module

    local_plugins = {
        name: plugin
        for name, plugin in framework.list_plugins().items()
        if plugin.__module__ in modules
    }
    if len(local_plugins) != 1:
        raise RuntimeError(
            f"Expected 1 local plugin, found {len(local_plugins)}: {sorted(local_plugins)}"
        )

    for module in modules.values():
        path = Path(module.__file__)
        visitor = volatility3_code_analysis.ModuleVisitor(module)
        visitor.visit(ast.parse(path.read_bytes(), filename=str(path)))
        if visitor.violations:
            raise RuntimeError("\n".join(map(str, visitor.violations)))

    name, plugin = next(iter(local_plugins.items()))
    framework.require_interface_version(*plugin._required_framework_version)
    for req in plugin.get_requirements():
        if req.name == "pod" and (
            not isinstance(req, requirements.StringRequirement) or not req.optional
        ):
            raise RuntimeError(f"{name}: --pod must be an optional string")
        if isinstance(req, requirements.VersionRequirement) and not req.optional:
            if req.unsatisfied(contexts.Context(), name):
                raise RuntimeError(f"{name}: {req.description}")

    help_text = subprocess.run(
        ["vol", "-p", "./plugins", "volatility-k8s", "--help"],
        cwd=root.parent,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout
    if not re.search(
        rf"^usage: vol {re.escape(name)}(?:\s|$)", help_text, re.MULTILINE
    ):
        raise RuntimeError(f"The public command did not select {name}")
    options = help_text.partition("\noptions:\n")[2].split("\n\n", 1)[0]
    if not re.search(r"^  --pod(?:[ =\t]|$)", options, re.MULTILINE):
        raise RuntimeError(f"{name} help does not declare --pod")
    for switch in FEATURE_SWITCHES:
        if not re.search(rf"^  --{switch}(?:  |$)", options, re.MULTILINE):
            raise RuntimeError(f"{name} help does not declare --{switch} as a flag")
    print(f"Checked {len(modules)} modules and 1 CLI plugin: {name}.")


if __name__ == "__main__":
    main()
