# NEXTRACE forensics Zeek policy (stage 2 enrichment). Loaded by the worker as
#   zeek -C -r <capture> LogAscii::use_json=T /opt/nextrace/zeek/nextrace.zeek
# Base protocol analysers (conn, dns, ssl, http, files) load by default; these add what the
# pipeline consumes: Community IDs on conn.log, hashes on files.log, and (appended at image build)
# the scan policy whose Scan::Port_Scan / Scan::Address_Scan notices corroborate stage 4
# (misc/scan on Zeek <6, the zeek/ncsa/bro-simple-scan package on Zeek 6+).
@load protocols/conn/community-id-logging
@load frameworks/files/hash-all-files
@load protocols/ssl/log-hostcerts-only
# scan-policy.zeek is written by the image build (misc/scan, @load packages, or a comment) and must be
# loaded before the @ifdef blocks below so the threshold redefs see the Scan:: identifiers.
@load ./scan-policy.zeek

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_EPOCH;

# Scan thresholds. Zeek 6+ counts RFC 1918 space as local (Site::local_nets) and bro-simple-scan then
# applies local_scan_threshold (250 failed host+port pairs) instead of scan_threshold (25). Forensic
# captures are mostly internal traffic and lateral-movement recon is exactly what DFIR looks for, so the
# local threshold is aligned with the classic misc/scan address-scan threshold (25). Stage 4 cites these.
@ifdef ( Scan::local_scan_threshold )
redef Scan::local_scan_threshold = 25;
@endif
@ifdef ( Scan::scan_threshold )
redef Scan::scan_threshold = 25;
@endif
