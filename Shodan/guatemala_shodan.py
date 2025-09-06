#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Script: guatemala_shodan.py
Requisitos:
  - Python 3.8+
  - pip install shodan python-dotenv
Uso básico:
  python guatemala_shodan.py --query 'city:"Jalapa"' \
      --student-id 202312345 --name "Brayan Omar Sitán Felipe" \
      --course "Telecomunicaciones" --section "Sección A (vespertino)" \
      --max-results 100
"""

import os
import sys
import re
import time
import json
import argparse
from collections import defaultdict

try:
    import shodan
except ImportError:
    print("Falta la librería 'shodan'. Instala con: pip install shodan", file=sys.stderr)
    sys.exit(1)

# ✅ Importar dotenv para leer API Key del archivo .env
from dotenv import load_dotenv
load_dotenv()

FORBIDDEN_FILTERS = {r"\borg\s*:"}  # Prohibido por enunciado
QUERY_ENFORCED = 'country:"GT"'     # Fuerza Guatemala

def validate_query(user_query: str):
    lowered = user_query.lower()
    for patt in FORBIDDEN_FILTERS:
        if re.search(patt, lowered):
            raise ValueError("El uso de filtros 'org:' está prohibido por el enunciado.")
    return True

def merge_query_with_country(user_query: str) -> str:
    has_gt = re.search(r'country\s*:\s*"?gt"?', user_query, flags=re.I)
    if has_gt:
        return user_query
    if user_query.strip():
        return f'({user_query}) {QUERY_ENFORCED}'
    return QUERY_ENFORCED

def yield_results(api: shodan.Shodan, query: str, max_results: int, page_delay: float = 1.0):
    page = 1
    total_yielded = 0
    while True:
        try:
            data = api.search(query, page=page)
        except shodan.APIError as e:
            if "limit" in str(e).lower() or "rate" in str(e).lower():
                time.sleep(2.5)
                continue
            raise

        matches = data.get("matches", []) or []
        if not matches:
            break

        for m in matches:
            yield m
            total_yielded += 1
            if max_results and total_yielded >= max_results:
                return

        page += 1
        if total_yielded >= data.get("total", 0):
            break
        time.sleep(page_delay)

def format_host_line(m: dict) -> str:
    ip_str = m.get("ip_str") or m.get("ip") or "-"
    port = m.get("port", "-")
    org = m.get("org") or "-"
    hostnames = ",".join(m.get("hostnames") or []) or "-"
    product = m.get("product") or m.get("_shodan", {}).get("module") or "-"
    city = (m.get("location") or {}).get("city") or "-"
    banner = m.get("data") or ""
    banner_oneline = " ".join(banner.strip().split())[:140]
    return f"{ip_str:>15}  {str(port):>5}  {city:<20}  {org:<25}  {hostnames:<30}  {product:<20}  {banner_oneline}"

def main():
    parser = argparse.ArgumentParser(
        description="Consulta Shodan enfocada a Guatemala y genera resumen de IPs por puerto abierto."
    )
    parser.add_argument("--query", required=False, default="", help="Filtro de Shodan, p.ej. 'city:\"Jalapa\"' o 'port:3389 product:Apache'. (SIN org:)")
    parser.add_argument("--max-results", type=int, default=0, help="Máximo de resultados a procesar (0 = sin límite).")
    parser.add_argument("--student-id", required=True, help="Número de carné.")
    parser.add_argument("--name", required=True, help="Nombre completo del estudiante.")
    parser.add_argument("--course", required=True, help="Curso.")
    parser.add_argument("--section", required=True, help="Sección.")
    args = parser.parse_args()

    # ✅ Lee la API Key desde .env
    api_key = os.getenv("SHODAN_API_KEY", "").strip()
    if not api_key:
        print("Debe definir SHODAN_API_KEY en un archivo .env o como variable de entorno.", file=sys.stderr)
        sys.exit(2)

    validate_query(args.query or "")
    final_query = merge_query_with_country(args.query or "")

    api = shodan.Shodan(api_key)

    print("=" * 120)
    print("CONSULTA SHODAN (Guatemala)")
    print(f"Filtro aplicado: {final_query}")
    print("-" * 120)
    print(f"{'IP':>15}  {'Port':>5}  {'Ciudad':<20}  {'Org':<25}  {'Hostnames':<30}  {'Producto':<20}  Banner")
    print("-" * 120)

    all_rows = []
    ports_to_ips = defaultdict(set)
    unique_ips = set()

    try:
        for m in yield_results(api, final_query, max_results=args.max_results):
            line = format_host_line(m)
            print(line)
            ip = m.get("ip_str") or m.get("ip")
            port = m.get("port")
            if ip:
                unique_ips.add(ip)
                if port is not None:
                    ports_to_ips[int(port)].add(ip)
            all_rows.append(m)
    except Exception as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        sys.exit(3)

    print("\n" + "=" * 120)
    print("RESUMEN")
    print(f"Total de direcciones IP identificadas: {len(unique_ips)}")
    print("Total de IPs por puerto abierto:")
    for p in sorted(ports_to_ips.keys()):
        print(f"  - Puerto {p}: {len(ports_to_ips[p])} IP(s)")

    print("\nDatos del estudiante:")
    print(f"  Carné:   {args.student_id}")
    print(f"  Nombre:  {args.name}")
    print(f"  Curso:   {args.course}")
    print(f"  Sección: {args.section}")
    print("=" * 120)

if __name__ == "__main__":
    main()