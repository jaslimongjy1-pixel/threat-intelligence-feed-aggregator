from datetime import datetime, timezone
import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL_TEMPLATE = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
EPSS_URL_TEMPLATE = "https://api.first.org/data/v1/epss?cve={cve_id}"

HEADERS = {"User-Agent": "TIFA-LiveFeedCheck/1.0"}
TIMEOUT_SECONDS = 30
CVSS_PRIORITY_KEYS = ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2")


def extract_cvss(cve_obj):
    if not cve_obj:
        return None, "Not found (NVD response unavailable)"
    metrics = cve_obj.get("metrics") or {}
    for key in CVSS_PRIORITY_KEYS:
        entries = metrics.get(key)
        if isinstance(entries, list) and entries:
            for idx, entry in enumerate(entries):
                cvss_data = (entry or {}).get("cvssData") or {}
                score = cvss_data.get("baseScore")
                if score is not None:
                    return score, f"vulnerabilities[0].cve.metrics.{key}[{idx}].cvssData.baseScore"
    return None, "Not found in cvssMetricV31/V40/V30/V2"


def main():
    now_utc = datetime.now(timezone.utc)
    now_local = datetime.now().astimezone()

    print("TIFA Live Feed Field Check")
    print(f"Run timestamp (UTC)  : {now_utc.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    print(f"Run timestamp (Local): {now_local.strftime('%Y-%m-%d %H:%M:%S %Z (%z)')}")
    print("-" * 80)

    # 1. Query CISA KEV catalog
    kev_entry = None
    selected_cve = None
    try:
        kev_resp = requests.get(KEV_URL, headers=HEADERS, timeout=TIMEOUT_SECONDS)
        kev_resp.raise_for_status()
        kev_data = kev_resp.json()
        vulns = kev_data.get("vulnerabilities") or []
        print(
            f"[CISA KEV]   HTTP {kev_resp.status_code} | "
            f"catalogVersion={kev_data.get('catalogVersion')} | "
            f"totalCount={len(vulns)}"
        )
        if vulns:
            kev_entry = max(vulns, key=lambda item: item.get("dateAdded") or "")
            selected_cve = kev_entry.get("cveID")
            print(
                f"             Latest by dateAdded: cveID={selected_cve} | "
                f"dateAdded={kev_entry.get('dateAdded')} | "
                f"dueDate={kev_entry.get('dueDate')}"
            )
        else:
            print("             No vulnerabilities returned in CISA KEV catalog.")
    except Exception as exc:
        print(f"[CISA KEV]   ERROR: {exc}")

    # 2. Query NVD 2.0 for the selected CVE
    nvd_cve_obj = None
    cvss_score = None
    cvss_path = "Not queried"
    if selected_cve:
        try:
            nvd_url = NVD_URL_TEMPLATE.format(cve_id=selected_cve)
            nvd_resp = requests.get(nvd_url, headers=HEADERS, timeout=TIMEOUT_SECONDS)
            nvd_resp.raise_for_status()
            nvd_data = nvd_resp.json()
            nvd_vulns = nvd_data.get("vulnerabilities") or []
            if nvd_vulns:
                nvd_cve_obj = (nvd_vulns[0] or {}).get("cve") or {}
                cvss_score, cvss_path = extract_cvss(nvd_cve_obj)
                print(
                    f"[NVD 2.0]    HTTP {nvd_resp.status_code} | "
                    f"id={nvd_cve_obj.get('id')} | "
                    f"vulnStatus={nvd_cve_obj.get('vulnStatus')} | "
                    f"published={nvd_cve_obj.get('published')}"
                )
                print(f"             CVSS baseScore={cvss_score} | path={cvss_path}")
            else:
                cvss_path = "No CVE record returned by NVD 2.0"
                print(f"[NVD 2.0]    HTTP {nvd_resp.status_code} | No CVE record found for {selected_cve}")
        except Exception as exc:
            cvss_path = f"Error: {exc}"
            print(f"[NVD 2.0]    ERROR: {exc}")
    else:
        print("[NVD 2.0]    Skipped (no CVE selected from CISA KEV)")

    # 3. Query FIRST EPSS for the selected CVE
    epss_entry = None
    if selected_cve:
        try:
            epss_url = EPSS_URL_TEMPLATE.format(cve_id=selected_cve)
            epss_resp = requests.get(epss_url, headers=HEADERS, timeout=TIMEOUT_SECONDS)
            epss_resp.raise_for_status()
            epss_data = epss_resp.json()
            data_rows = epss_data.get("data") or []
            if data_rows:
                epss_entry = data_rows[0]
                print(
                    f"[FIRST EPSS] HTTP {epss_resp.status_code} | "
                    f"cve={epss_entry.get('cve')} | "
                    f"epss={epss_entry.get('epss')} | "
                    f"percentile={epss_entry.get('percentile')} | "
                    f"date={epss_entry.get('date')}"
                )
            else:
                print(f"[FIRST EPSS] HTTP {epss_resp.status_code} | No EPSS entry found for {selected_cve}")
        except Exception as exc:
            print(f"[FIRST EPSS] ERROR: {exc}")
    else:
        print("[FIRST EPSS] Skipped (no CVE selected from CISA KEV)")

    # 4. 7-field verification table
    checks = [
        (
            "1. CVE ID",
            "NVD 2.0",
            bool(nvd_cve_obj and nvd_cve_obj.get("id")),
            "vulnerabilities[0].cve.id",
        ),
        (
            "2. CVSS base score",
            "NVD 2.0",
            cvss_score is not None,
            cvss_path,
        ),
        (
            "3. NVD analysis status",
            "NVD 2.0",
            bool(nvd_cve_obj and nvd_cve_obj.get("vulnStatus")),
            "vulnerabilities[0].cve.vulnStatus",
        ),
        (
            "4. Published date",
            "NVD 2.0",
            bool(nvd_cve_obj and nvd_cve_obj.get("published")),
            "vulnerabilities[0].cve.published",
        ),
        (
            "5. KEV listing / CVE match",
            "CISA KEV",
            bool(kev_entry and kev_entry.get("cveID")),
            "vulnerabilities[].cveID",
        ),
        (
            "6. KEV date added",
            "CISA KEV",
            bool(kev_entry and kev_entry.get("dateAdded")),
            "vulnerabilities[].dateAdded",
        ),
        (
            "7. EPSS score",
            "FIRST EPSS",
            bool(epss_entry and epss_entry.get("epss") is not None),
            "data[0].epss",
        ),
    ]

    print("-" * 80)
    print(f"{'Screen Field':<28} {'Feed':<12} {'Found':<7} {'Real JSON Path'}")
    print("-" * 80)
    verified = 0
    for field_name, feed_name, found, json_path in checks:
        status = "Yes" if found else "No"
        if found:
            verified += 1
        print(f"{field_name:<28} {feed_name:<12} {status:<7} {json_path}")
    print("-" * 80)
    print(f"Summary: {verified}/7 screen fields verified against live API responses.")


if __name__ == "__main__":
    main()
