from app.scanners.tools.registry import all_adapters, load_tools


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
