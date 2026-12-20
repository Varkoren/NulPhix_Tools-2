import os
import sys


def _ensure_deps():
    try:
        import requests
        return
    except ModuleNotFoundError:
        pass
    if os.environ.get("NULPHYX_BOOTSTRAPPED") == "1":
        print("Не хватает модуля requests. Установи: python3 -m pip install -r requirements.txt")
        sys.exit(1)
    here = os.path.dirname(os.path.abspath(__file__))
    for rel in ((".venv", "bin", "python3"), (".venv", "bin", "python"),
                (".venv", "Scripts", "python.exe")):
        exe = os.path.join(here, *rel)
        if os.path.isfile(exe) and os.path.abspath(exe) != os.path.abspath(sys.executable):
            os.environ["NULPHYX_BOOTSTRAPPED"] = "1"
            os.execv(exe, [exe, os.path.abspath(__file__), *sys.argv[1:]])
    print("Не хватает модуля requests. Установи: python3 -m pip install -r requirements.txt")
    sys.exit(1)


_ensure_deps()

from nullphyx.config import C
from nullphyx.cli.menu import main_menu
from nullphyx.cli.ui import boot

from nullphyx.router import (Router, check_header, default_gateway, find_router,
                             local_ip, local_mac, page_token, parse_xml_instances,
                             xml_status)
from nullphyx.locker import (push_block, rollback, preflight_block, filter_keywords,
                             apply_url_filter, undo_url_filter, adapter_apply,
                             adapter_undo, force_cleanup, dns_hosts, get_url_global,
                             get_url_rules, get_filter_global, set_filter_global,
                             add_url_rule, delete_url_rule, pick_sink_ip, flush_dns)
from nullphyx.state import load_state, save_state, clear_state, state_active
from nullphyx.apps import APPS, APP_ALIASES, resolve_app, print_apps, rule_name
from nullphyx.config import MAX_URL_RULES, MAX_DNS_HOSTS, STATE_FILE, ADMIN_USER, ADMIN_PASS, DEFAULT_GW


def main():
    boot()
    main_menu()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(C["gr"] + "\n  прервано. bench warm." + C["r"])
        sys.exit(0)
