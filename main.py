#!/usr/bin/env python3
# main.py — NULPHYX locker: точка входа (запуск: python3 main.py)
import sys

from nullphyx.config import C
from nullphyx.cli.menu import main_menu
from nullphyx.cli.ui import boot

# Совместимость: старые скрипты/тесты могли импортировать функции из main.
from nullphyx.router import (Router, check_header, default_gateway, find_router,  # noqa: F401
                             local_ip, local_mac, page_token, parse_xml_instances,
                             xml_status)
from nullphyx.locker import (push_block, rollback, preflight_block, filter_keywords,  # noqa: F401
                             apply_url_filter, undo_url_filter, adapter_apply,
                             adapter_undo, force_cleanup, dns_hosts, get_url_global,
                             get_url_rules, get_filter_global, set_filter_global,
                             add_url_rule, delete_url_rule, pick_sink_ip, flush_dns)
from nullphyx.state import load_state, save_state, clear_state, state_active  # noqa: F401
from nullphyx.apps import APPS, APP_ALIASES, resolve_app, print_apps, rule_name  # noqa: F401
from nullphyx.config import MAX_URL_RULES, MAX_DNS_HOSTS, STATE_FILE, ADMIN_USER, ADMIN_PASS, DEFAULT_GW  # noqa: F401


def main():
    boot()
    main_menu()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(C["gr"] + "\n  прервано. bench warm." + C["r"])
        sys.exit(0)
