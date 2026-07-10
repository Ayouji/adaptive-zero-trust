import structlog

logger = structlog.get_logger("aztsl.geo")

class GeoEngine:
    def analyze(self, source_ip: str) -> dict:
        # For MVP 2, simulate GeoIP lookup.
        # In a real-world scenario, this would use a MaxMind GeoLite2 database or similar.
        
        # Local IPs
        if source_ip.startswith("10.") or source_ip.startswith("192.168.") or source_ip.startswith("172.") or source_ip.startswith("127."):
            return {
                "country": "LOCAL",
                "city": "LOCAL",
                "asn": "AS0000",
                "is_vpn": False,
                "is_tor": False
            }

        # Mock malicious/risky IPs for demonstration
        if source_ip == "13.218.231.80":
            return {
                "country": "FR",
                "city": "Paris",
                "asn": "AS16276",
                "is_vpn": False,
                "is_tor": False
            }
        
        # High risk mock (e.g. TOR)
        if source_ip == "185.220.101.1":
            return {
                "country": "UNKNOWN",
                "city": "UNKNOWN",
                "asn": "UNKNOWN",
                "is_vpn": False,
                "is_tor": True
            }

        return {
            "country": "US",
            "city": "Unknown",
            "asn": "AS12345",
            "is_vpn": False,
            "is_tor": False
        }
