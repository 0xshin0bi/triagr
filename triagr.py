"""Attributer - IOC enrichment CLI entry point."""
import argparse
import datetime
import sys
from concurrent.futures import ThreadPoolExecutor

from colorama import Fore, Style

from config import RUNTIME_FILENAME, is_module_enabled
from utils import health
from utils.general import general_clean_ioc_from_bad_chars, remove_unknown_data_types_from_iocs
from utils.runtime import save_script_runtime_to_file
from apis.greynoise_client import gn_open_session
from orchestrator import enrich_resolution_usage, main_enrich_get_single_ioc_information
from output.normalized import normalize_results
from output.normalized_printer import print_normalized_result, print_source_connectivity

# Some Windows consoles default to a legacy codepage (e.g. cp1255) that can't
# encode the Unicode box-drawing characters used in the banner and report
# borders, crashing on the very first print(). Force UTF-8 wherever the
# runtime supports reconfiguring the stream.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")


def _read_iocs_from_file(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return [general_clean_ioc_from_bad_chars(line.strip())
                    for line in f if line.strip()]
    except OSError as e:
        print(f"[-] Cannot read input file: {e}")
        return []


def _dedup(iocs):
    return list(dict.fromkeys(iocs))


_PDF_WORKERS = 4


def main():
    # ------------------------- argparse setup---------------------------------------------#
    parser = argparse.ArgumentParser(description="Use for IOC attribution (if exists)")
    parser.add_argument("-s", "--single", type=str, dest="single",
                        help="enter a single IOC of the following types:\n 1.ip, fqdn, domain, md5, sha1, sha256")
    parser.add_argument("--ai", action="store_true", dest="use_ai",
                        help="Enable LLM-based AI verdict after enrichment (requires OPENAI_API_KEY in .env).")
    parser.add_argument("-pdf", "--pdf", type=str, dest="pdf_iocs", metavar="IOCS",
                        nargs="?", const="",
                        help="Comma-separated IOCs to enrich and export to a PDF report. "
                             "Omit the value when using -input to source IOCs from a file.")
    parser.add_argument("-o", "--output", type=str, dest="output_path", default=None,
                        help="Output path for the PDF (overrides auto-generated name).")
    parser.add_argument("-input", "--input", type=str, dest="input_file", metavar="FILE",
                        help="Path to a .txt file with newline-separated IOCs.")
    parser.add_argument("--table-ip", action="store_true", dest="table_ip",
                        help="Insert an IP comparison table at the start of the PDF (requires -pdf).")
    args = parser.parse_args()
    single_ioc   = args.single
    use_ai       = args.use_ai
    pdf_iocs_raw = args.pdf_iocs
    output_path  = args.output_path
    input_file   = args.input_file
    table_ip     = args.table_ip
    # Only open a GreyNoise session if the GN_SECRET is configured.
    gn_session = gn_open_session() if is_module_enabled("greynoise") else None

    # ------------------------------------------logo---------------------------------------------#
    ascii_art = f"""
{Fore.BLUE}{Style.BRIGHT}████████╗██████╗░██╗░█████╗░░██████╗░██████╗░
╚══██╔══╝██╔══██╗██║██╔══██╗██╔════╝░██╔══██╗
░░░██║░░░██████╔╝██║███████║██║░░██╗░██████╔╝
░░░██║░░░██╔══██╗██║██╔══██║██║░░╚██╗██╔══██╗
░░░██║░░░██║░░██║██║██║░░██║╚██████╔╝██║░░██║
░░░╚═╝░░░╚═╝░░╚═╝╚═╝╚═╝░░╚═╝░╚═════╝░╚═╝░░╚═╝
{Style.RESET_ALL}
"""
    print(ascii_art)

    # -------------------------------single ioc execution code-----------------------------#
    if single_ioc:
        print("[*] Getting single IOC information...\n")
        single_ioc = general_clean_ioc_from_bad_chars(single_ioc)
        collector = health.HealthCollector()
        (cs_single_result_dict, misp_single_result_dict,
         abuse_general_info_dict, gn_single_result_dict, ioc_type, tf_result_dict,
         sh_result_dict, vt_file_result_dict, vt_ip_result_dict,
         vt_file_relation_result_dict, ii_ip_result_dict, us_result_dict,
         cm_combined_dict, mdti_result_dict, spur_result_dict,
         censys_result_dict, vt_ip_relation_result_dict, vt_domain_result_dict,
         ) = main_enrich_get_single_ioc_information(single_ioc, gn_session, collector=collector)

        normalized = normalize_results(
            ioc_type,
            cs_single_result_dict, misp_single_result_dict,
            abuse_general_info_dict, gn_single_result_dict, tf_result_dict,
            sh_result_dict, vt_file_result_dict, vt_ip_result_dict,
            vt_file_relation_result_dict, ii_ip_result_dict, us_result_dict,
            cm_combined_dict, mdti_result_dict, spur_result_dict,
            censys_result_dict, vt_ip_relation_result_dict, vt_domain_result_dict,
            ioc_value=single_ioc,
        )
        enrich_resolution_usage(normalized, ioc_type)
        if use_ai:
            if is_module_enabled("llm"):
                from apis.llm_client import llm_enrich
                print("[*] Requesting AI verdict...\n")
                llm_verdict = llm_enrich(normalized, single_ioc, ioc_type)
                if llm_verdict:
                    normalized["llm_verdict"] = llm_verdict
                else:
                    print("[-] LLM: no verdict returned — continuing without AI verdict.")
            else:
                print("[-] LLM: OPENAI_API_KEY not set in .env — skipping AI verdict.")

        print_normalized_result(normalized)
        print_source_connectivity(health.build_api_health(collector))
        save_script_runtime_to_file(runtime_filename=RUNTIME_FILENAME)
        print("\n[+] General: Done. APIs with no results are not shown.")

    # --------------------------------- file input code -----------------------------------#
    elif input_file:
        file_iocs = _read_iocs_from_file(input_file)
        if not file_iocs:
            print("[-] No IOCs found in input file. Exiting.")
        elif pdf_iocs_raw is not None:
            # PDF mode: merge file IOCs with any comma-separated IOCs from -pdf
            from output.pdf_renderer import render_pdf_report

            extra = [general_clean_ioc_from_bad_chars(ioc.strip())
                     for ioc in pdf_iocs_raw.split(",") if ioc.strip()]
            raw_list = _dedup(file_iocs + extra)
            skipped, valid_iocs = remove_unknown_data_types_from_iocs(raw_list)
            for s in skipped:
                print(f"[!] Skipping unrecognized IOC: {s}")
            if not valid_iocs:
                print("[-] No valid IOCs to process. Exiting.")
            else:
                ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                final_path = output_path or f"triagr_report_{ts}.pdf"
                # One shared collector across all IOCs → the PDF's top-of-report
                # connectivity table is an aggregate for the whole run.
                collector = health.HealthCollector()

                def _enrich_one_input(ioc):
                    print(f"[*] Enriching: {ioc}")
                    (cs, misp, abuse, gn, ioc_type, tf, sh, vt_file, vt_ip,
                     vt_rel, ii, us, cm, mdti, spur, censys, vt_ip_rel, vt_dom,
                     ) = main_enrich_get_single_ioc_information(ioc, gn_session, collector=collector)
                    norm = normalize_results(
                        ioc_type, cs, misp, abuse, gn, tf, sh, vt_file, vt_ip,
                        vt_rel, ii, us, cm, mdti, spur, censys, vt_ip_rel, vt_dom,
                        ioc_value=ioc,
                    )
                    enrich_resolution_usage(norm, ioc_type)
                    return ioc, norm

                with ThreadPoolExecutor(max_workers=_PDF_WORKERS) as pool:
                    results = list(pool.map(_enrich_one_input, valid_iocs))
                render_pdf_report(results, final_path, table_ip=table_ip,
                                  api_health=health.build_api_health(collector))
                print(f"\n[+] PDF report saved to: {final_path}")
                save_script_runtime_to_file(runtime_filename=RUNTIME_FILENAME)
        else:
            # Console mode: enrich and print each IOC
            skipped, valid_iocs = remove_unknown_data_types_from_iocs(_dedup(file_iocs))
            for s in skipped:
                print(f"[!] Skipping unrecognized IOC: {s}")
            for ioc in valid_iocs:
                print(f"[*] Getting information for: {ioc}\n")
                collector = health.HealthCollector()
                (cs_single_result_dict, misp_single_result_dict,
                 abuse_general_info_dict, gn_single_result_dict, ioc_type, tf_result_dict,
                 sh_result_dict, vt_file_result_dict, vt_ip_result_dict,
                 vt_file_relation_result_dict, ii_ip_result_dict, us_result_dict,
                 cm_combined_dict, mdti_result_dict, spur_result_dict,
                 censys_result_dict, vt_ip_relation_result_dict, vt_domain_result_dict,
                 ) = main_enrich_get_single_ioc_information(ioc, gn_session, collector=collector)
                normalized = normalize_results(
                    ioc_type,
                    cs_single_result_dict, misp_single_result_dict,
                    abuse_general_info_dict, gn_single_result_dict, tf_result_dict,
                    sh_result_dict, vt_file_result_dict, vt_ip_result_dict,
                    vt_file_relation_result_dict, ii_ip_result_dict, us_result_dict,
                    cm_combined_dict, mdti_result_dict, spur_result_dict,
                    censys_result_dict, vt_ip_relation_result_dict, vt_domain_result_dict,
                    ioc_value=ioc,
                )
                enrich_resolution_usage(normalized, ioc_type)
                print_normalized_result(normalized)
                print_source_connectivity(health.build_api_health(collector))
            save_script_runtime_to_file(runtime_filename=RUNTIME_FILENAME)
            print("\n[+] General: Done. APIs with no results are not shown.")

    # --------------------------------- pdf export code -----------------------------------#
    elif pdf_iocs_raw:
        from output.pdf_renderer import render_pdf_report

        raw_list = _dedup([general_clean_ioc_from_bad_chars(ioc.strip())
                    for ioc in pdf_iocs_raw.split(",") if ioc.strip()])
        skipped, valid_iocs = remove_unknown_data_types_from_iocs(raw_list)
        for s in skipped:
            print(f"[!] Skipping unrecognized IOC: {s}")
        if not valid_iocs:
            print("[-] No valid IOCs to process. Exiting.")
        else:
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            final_path = output_path or f"triagr_report_{ts}.pdf"
            # One shared collector across all IOCs → the PDF's top-of-report
            # connectivity table is an aggregate for the whole run.
            collector = health.HealthCollector()

            def _enrich_one_pdf(ioc):
                print(f"[*] Enriching: {ioc}")
                (cs, misp, abuse, gn, ioc_type, tf, sh, vt_file, vt_ip,
                 vt_rel, ii, us, cm, mdti, spur, censys, vt_ip_rel, vt_dom,
                 ) = main_enrich_get_single_ioc_information(ioc, gn_session, collector=collector)
                norm = normalize_results(
                    ioc_type, cs, misp, abuse, gn, tf, sh, vt_file, vt_ip,
                    vt_rel, ii, us, cm, mdti, spur, censys, vt_ip_rel, vt_dom,
                    ioc_value=ioc,
                )
                enrich_resolution_usage(norm, ioc_type)
                return ioc, norm

            with ThreadPoolExecutor(max_workers=_PDF_WORKERS) as pool:
                results = list(pool.map(_enrich_one_pdf, valid_iocs))

            render_pdf_report(results, final_path, table_ip=table_ip,
                              api_health=health.build_api_health(collector))
            print(f"\n[+] PDF report saved to: {final_path}")
            save_script_runtime_to_file(runtime_filename=RUNTIME_FILENAME)


if __name__ == "__main__":
    main()
