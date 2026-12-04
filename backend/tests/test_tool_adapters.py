from app.scanners.tools.registry import all_adapters, get_adapter, load_tools


def test_all_external_tool_adapters_register():
    load_tools()
    names = {adapter.name for adapter in all_adapters()}
    assert {"subfinder", "amass", "dnsx", "naabu", "httpx", "whatweb", "katana", "nuclei", "zap", "greenbone"} <= names


def test_binary_override_applies_to_version_and_execution_commands():
    from app.scanners.tools.registry import get_adapter

    load_tools()
    adapter_class = get_adapter("whatweb")
    adapter = adapter_class()
    binary = "/opt/custom/whatweb"

    version_command = adapter.version_command()
    version_command[0] = binary

    assert version_command == [binary, "--version"]
    assert adapter.run_command({"target": "https://authorized.example"}, {"binary_path": binary}) == [
        binary, "https://authorized.example", "--log-json", "/dev/stdout", "-a", "1"
    ]


def test_version_command_options_match_tool_cli():
    from app.scanners.tools.registry import get_adapter

    load_tools()
    assert get_adapter("whatweb")().version_command() == ["whatweb", "--version"]
    assert get_adapter("nuclei")().version_command() == ["nuclei", "-version"]


def test_amass_passive_mode_uses_v5_default_and_active_mode_flag():
    from app.scanners.tools.registry import get_adapter

    load_tools()
    adapter = get_adapter("amass")()

    assert adapter.build_command({"domain": "authorized.example"}) == [
        "amass", "enum", "-d", "authorized.example", "-nocolor"
    ]
    assert adapter.build_command({"domain": "authorized.example", "passive": False})[-1] == "-active"


def _stub_binary(tmp_path, name: str, body: str) -> str:
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return str(path)


def test_python_httpx_console_script_is_not_reported_as_scanner(tmp_path):
    """The Python httpx client accepts --version but is not the scanner.

    Reproduces the field bug where `pip install httpx` shadowed the
    ProjectDiscovery binary and the UI showed the scanner as installed.
    """
    from app.scanners.tools.registry import get_adapter

    load_tools()
    fake = _stub_binary(tmp_path, "httpx", 'echo "Usage: httpx [OPTIONS] URL"\necho "Error: No such option \'-version\'." >&2\nexit 2\n')
    installed, version = get_adapter("httpx")().detect_version({"binary_path": fake})

    assert installed is False
    assert "No such option" in version


def test_version_marker_rejects_unrelated_binary_with_zero_exit(tmp_path):
    from app.scanners.tools.registry import get_adapter

    load_tools()
    fake = _stub_binary(tmp_path, "httpx", 'echo "some other tool v1.0"\nexit 0\n')
    installed, version = get_adapter("httpx")().detect_version({"binary_path": fake})

    assert installed is False
    assert "some other tool" in version


def test_real_scanner_version_output_is_accepted(tmp_path):
    from app.scanners.tools.registry import get_adapter

    load_tools()
    fake = _stub_binary(tmp_path, "httpx", 'echo "[INF] Current Version: v1.13.0 (latest)"; exit 0\n')
    installed, version = get_adapter("httpx")().detect_version({"binary_path": fake})

    assert installed is True
    assert "v1.13.0" in version


def test_every_adapter_reports_missing_binary_as_not_installed(tmp_path):
    load_tools()
    missing = str(tmp_path / "definitely-not-installed")
    for adapter_class in all_adapters():
        adapter = adapter_class()
        if adapter.name in {"zap", "greenbone"}:
            continue  # service-backed: probed over the network, not via PATH
        installed, _ = adapter.detect_version({"binary_path": missing})
        assert installed is False, adapter.name
        assert adapter.check_installed({"binary_path": missing}) is False, adapter.name


def test_service_adapters_do_not_claim_install_without_a_reachable_service(monkeypatch):
    """ZAP/Greenbone are installed by deploying a service, not a binary."""
    from app.scanners.tools.registry import get_adapter

    load_tools()
    monkeypatch.setenv("ZAP_API_URL", "http://127.0.0.1:1")  # nothing listens
    adapter = get_adapter("zap")()
    assert adapter.detect_version() == (False, "")
    assert adapter.check_installed() is False


def test_multiline_logo_banner_yields_the_version_line(tmp_path):
    """ProjectDiscovery tools print an ASCII logo before the version line.

    Returning the first line makes the UI show logo art instead of a version.
    """
    load_tools()
    out = "   __    __  __       _  __\n  / /_  / /_/ /_____ | |/ /\n[INF] Current Version: v1.13.0\n"
    fake = _stub_binary(tmp_path, "httpx-with-logo", f"cat <<'BANNER'\n{out}BANNER\n")
    installed, version = get_adapter("httpx")().detect_version({"binary_path": fake})

    assert installed is True
    assert version == "[INF] Current Version: v1.13.0"


def test_amass_reports_version_without_marker(tmp_path):
    """amass v5 prints a bare `v5.1.3`; there is no product-name marker."""
    load_tools()
    fake = _stub_binary(tmp_path, "amass", 'echo "v5.1.3"\n')

    installed, version = get_adapter("amass")().detect_version({"binary_path": fake})

    assert installed is True
    assert version == "v5.1.3"


def test_marker_tools_reject_a_hijacked_command_name(tmp_path):
    """Every marker-carrying scanner must fail closed on a look-alike binary."""
    load_tools()
    for adapter_class in all_adapters():
        adapter = adapter_class()
        if not adapter.version_marker:
            continue
        fake = _stub_binary(tmp_path, f"fake-{adapter.name}", 'echo "not the real tool"; exit 0\n')
        installed, _ = adapter.detect_version({"binary_path": fake})
        assert installed is False, f"{adapter.name} accepted a look-alike binary"


def test_nuclei_reports_missing_templates(tmp_path, monkeypatch):
    """nuclei runs fine without templates but silently returns nothing."""
    from app.scanners.tools.registry import get_adapter

    load_tools()
    empty = tmp_path / "nuclei-templates"
    empty.mkdir()
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(empty))
    monkeypatch.setattr("os.path.expanduser", lambda p: str(tmp_path / "absent"))

    warnings = get_adapter("nuclei")().environment_warnings()

    assert any("模板" in w for w in warnings)


def test_nuclei_templates_present_produces_no_warning(tmp_path, monkeypatch):
    from app.scanners.tools.registry import get_adapter

    load_tools()
    populated = tmp_path / "nuclei-templates"
    populated.mkdir()
    (populated / "cves").write_text("template")
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(populated))

    assert get_adapter("nuclei")().environment_warnings() == []


def test_naabu_warns_when_capability_missing(tmp_path, monkeypatch):
    """SYN scanning fails without cap_net_raw on a non-root worker."""
    import os as _os
    import subprocess as _subprocess

    from app.scanners.tools.registry import get_adapter

    load_tools()
    fake = _stub_binary(tmp_path, "naabu", "exit 0\n")
    monkeypatch.setattr("shutil.which", lambda b: fake if b == "naabu" else None)
    monkeypatch.setattr(_os, "geteuid", lambda: 1000)
    monkeypatch.setattr(_subprocess, "run", lambda *a, **k: _subprocess.CompletedProcess(a, 0, "", ""))

    warnings = get_adapter("naabu")().environment_warnings()

    assert any("cap_net_raw" in w for w in warnings)


def test_naabu_silent_when_run_as_root(monkeypatch):
    import os as _os

    from app.scanners.tools.registry import get_adapter

    load_tools()
    monkeypatch.setattr(_os, "geteuid", lambda: 0)

    assert get_adapter("naabu")().environment_warnings() == []
