rule SOC_L2_07_Sync_Gateway_HTTP
{
    meta:
        description = "Find the lab HTTP request pattern in a small capture or exported stream"
        author = "Satyavolu Jaya Krishna Reddy"
        scope = "Training indicator only. Does not identify malware."
        date = "2026-12-28"
    strings:
        $host = "Host: sync-gw.test\r\n" ascii nocase
        $agent = "User-Agent: LabClient/1.0\r\n" ascii nocase
        $uri_check = "GET /check.txt HTTP/1.1\r\n" ascii
        $uri_pulse = "GET /pulse HTTP/1.1\r\n" ascii
    condition:
        filesize < 10MB and $host and $agent and 1 of ($uri_*)
}
