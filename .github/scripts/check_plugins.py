"""Check this repository's plugins against the installed Volatility release."""

import ast
import importlib
import subprocess
from pathlib import Path

import volatility3_code_analysis
from volatility3 import framework, plugins
from volatility3.framework import contexts
from volatility3.framework.configuration import requirements


def main():
    root = Path("plugins").resolve()
    plugins.__path__.insert(0, str(root))
    modules = set()
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).with_suffix("").parts
        if path.name == "__init__.py":
            parts = parts[:-1]
        if not parts:
            continue
        module = importlib.import_module(".".join((plugins.__name__, *parts)))
        if Path(module.__file__).resolve() != path:
            raise RuntimeError(f"{path} resolved to {module.__file__}")
        visitor = volatility3_code_analysis.ModuleVisitor(module)
        visitor.visit(ast.parse(path.read_bytes(), filename=str(path)))
        if visitor.violations:
            raise RuntimeError("\n".join(map(str, visitor.violations)))
        modules.add(module.__name__)

    local_plugins = {
        name: plugin
        for name, plugin in framework.list_plugins().items()
        if plugin.__module__ in modules
    }
    for name, plugin in local_plugins.items():
        framework.require_interface_version(*plugin._required_framework_version)
        for req in plugin.get_requirements():
            if isinstance(req, requirements.VersionRequirement) and not req.optional:
                if req.unsatisfied(contexts.Context(), name):
                    raise RuntimeError(f"{name}: {req.description}")
        subprocess.run(
            ["vol", "--offline", "-p", str(root), name, "--help"], check=True
        )
    print(f"Checked {len(modules)} modules and {len(local_plugins)} CLI plugins.")


if __name__ == "__main__":
    main()
