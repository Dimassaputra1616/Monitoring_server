import json
from datetime import datetime, timezone
from pathlib import Path
import importlib.util
import tempfile
import unittest

AGENT_PATH = Path(__file__).resolve().parents[1] / "sentinelpulse-agent.py"
spec = importlib.util.spec_from_file_location("sentinelpulse_agent", AGENT_PATH)
assert spec and spec.loader
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class SentinelPulseAgentTest(unittest.TestCase):
    def test_parse_meminfo_uses_memavailable(self) -> None:
        sample = """
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    6553600 kB
Buffers:          512000 kB
Cached:          3000000 kB
SwapTotal:       4096000 kB
SwapFree:        3072000 kB
"""
        result = agent.parse_meminfo(sample)
        self.assertEqual(result["ram_usage"], 60.0)
        self.assertEqual(result["swap_usage"], 25.0)
        self.assertEqual(result["ram_total_mb"], 16000.0)

    def test_parse_ssh_failures_counts_recent_attempts_and_ranks_ips(self) -> None:
        now = datetime(2026, 12, 14, 13, 50, 30, tzinfo=timezone.utc)
        lines = [
            "2026-12-14T13:50:05+00:00 prod-01 sshd[101]: Failed password for invalid user admin from 185.220.101.4 port 55212 ssh2",
            "2026-12-14T13:50:12+00:00 prod-01 sshd[102]: Failed password for root from 185.220.101.4 port 55213 ssh2",
            "2026-12-14T13:50:19+00:00 prod-01 sshd[103]: Invalid user deploy from 45.155.205.91 port 41002",
            "2026-12-14T13:45:00+00:00 prod-01 sshd[090]: Failed password for root from 198.51.100.9 port 33210 ssh2",
        ]
        res = agent.parse_ssh_failures(lines, now=now, window_seconds=60)
        self.assertEqual(res["failed_ssh_last_min"], 3)
        self.assertEqual(res["top_attacker_ips"], ["185.220.101.4", "45.155.205.91"])
        self.assertIn("admin", res["attempted_usernames"])
        self.assertIn("root", res["attempted_usernames"])

    def test_parse_ss_listening_ports_filters_loopback_and_sorts(self) -> None:
        sample = """
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:*
tcp   LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*
tcp   LISTEN 0      511    0.0.0.0:443         0.0.0.0:*
tcp   LISTEN 0      511    [::]:80             [::]:*
tcp   LISTEN 0      128    127.0.0.1:5432      0.0.0.0:*
"""
        ports = agent.parse_ss_listening_ports(sample)
        self.assertEqual(ports, [22, 80, 443])

    def test_file_integrity_monitoring_detects_sha256_modification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            target = tmp_path / "sshd_config"
            state_dir = tmp_path / "state"
            target.write_text("PermitRootLogin no\n", encoding="utf-8")

            first = agent.check_file_integrity([str(target)], str(state_dir), init_baseline=True)
            self.assertEqual(first["modified_files"], [])

            second = agent.check_file_integrity([str(target)], str(state_dir), init_baseline=False)
            self.assertEqual(second["modified_files"], [])

            target.write_text("PermitRootLogin yes\n", encoding="utf-8")
            third = agent.check_file_integrity([str(target)], str(state_dir), init_baseline=False)
            self.assertEqual(third["modified_files"], [str(target)])

    def test_parse_proc_net_dev_and_tcp_states(self) -> None:
        net_dev_sample = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 12000   100    0    0    0     0          0         0    12000   100    0    0    0     0       0          0
  eth0: 500000  400    1    2    0     0          0         0   250000   200    0    1    0     0       0          0
"""
        parsed = agent.parse_proc_net_dev(net_dev_sample)
        self.assertNotIn("lo", parsed)
        self.assertIn("eth0", parsed)
        self.assertEqual(parsed["eth0"]["rx_bytes"], 500000)
        self.assertEqual(parsed["eth0"]["rx_errors"], 1)
        self.assertEqual(parsed["eth0"]["tx_dropped"], 1)

        ss_sample = """State      Recv-Q Send-Q Local Address:Port  Peer Address:Port
LISTEN     0      128    0.0.0.0:22          0.0.0.0:*
ESTAB      0      0      10.0.0.5:22         10.0.0.1:55122
ESTAB      0      0      10.0.0.5:443        198.51.100.2:41234
TIME-WAIT  0      0      10.0.0.5:443        198.51.100.9:52110
SYN-RECV   0      0      10.0.0.5:443        185.220.101.4:33211
"""
        tcp = agent.parse_ss_tcp_states(ss_sample)
        self.assertEqual(tcp["established"], 2)
        self.assertEqual(tcp["time_wait"], 1)
        self.assertEqual(tcp["syn_recv"], 1)
        self.assertEqual(tcp["listen"], 1)

    def test_parse_docker_stats_and_top_processes(self) -> None:
        ps_out = '{"ID":"abc123def456","Image":"postgres:16-alpine","Names":"sp-postgres","State":"running","Status":"Up 3 days"}\n'
        stats_out = '{"Name":"sp-postgres","CPUPerc":"1.45%","MemUsage":"120MiB / 2GiB","MemPerc":"5.86%"}\n'
        containers = agent.parse_docker_stats(ps_out, stats_out)
        self.assertEqual(len(containers), 1)
        self.assertEqual(containers[0]["name"], "sp-postgres")
        self.assertEqual(containers[0]["state"], "running")
        self.assertEqual(containers[0]["cpu_pct"], "1.45%")

        proc_out = """  PID %CPU %MEM COMMAND
 1024 34.2  4.1 php8.4
 2048 12.8  2.5 node
"""
        procs = agent.parse_top_processes(proc_out)
        self.assertEqual(len(procs), 2)
        self.assertEqual(procs[0]["pid"], 1024)
        self.assertEqual(procs[0]["command"], "php8.4")
        self.assertEqual(procs[0]["cpu_pct"], 34.2)

    def test_execute_mitigation_command_validation_and_actions(self) -> None:
        status, msg = agent.execute_mitigation_command(
            {"command_type": "ban_ip", "target_value": "not-an-ip; rm -rf /"}
        )
        self.assertEqual(status, "failed")
        self.assertIn("Rejected", msg)

        status, msg = agent.execute_mitigation_command(
            {"command_type": "restart_service", "target_value": "nginx;whoami"}
        )
        self.assertEqual(status, "failed")
        self.assertIn("Rejected", msg)

        orig_run_cmd = agent.run_cmd
        try:
            calls: list[list[str]] = []

            def fake_run_cmd(args: list[str], timeout: float = 3.0) -> tuple[int, str]:
                calls.append(args)
                return 0, "ok"

            agent.run_cmd = fake_run_cmd

            st_unban, _ = agent.execute_mitigation_command(
                {"command_type": "unban_ip", "target_value": "203.0.113.99"}
            )
            self.assertEqual(st_unban, "executed")
            self.assertEqual(calls[-1], ["fail2ban-client", "set", "sshd", "unbanip", "203.0.113.99"])

            st_restart, _ = agent.execute_mitigation_command(
                {"command_type": "restart_service", "target_value": "nginx"}
            )
            self.assertEqual(st_restart, "executed")
            self.assertEqual(calls[-1], ["systemctl", "restart", "nginx"])
        finally:
            agent.run_cmd = orig_run_cmd

    def test_parse_proxmox_guests(self) -> None:
        qemu_json = '[{"vmid":101,"name":"web-laravel","status":"running","cpu":0.25,"cpus":2,"mem":4294967296,"maxmem":8589934592,"disk":0,"maxdisk":107374182400,"netin":100000,"netout":50000,"uptime":1200}]'
        lxc_json = '[{"vmid":103,"name":"sentinelpulse","status":"running","cpu":0.1,"cpus":4,"mem":1073741824,"maxmem":4294967296,"disk":0,"maxdisk":34359738368,"netin":0,"netout":0,"uptime":3600}]'
        guests, counters = agent.parse_proxmox_guests(
            qemu_json,
            lxc_json,
            prev_counters={"qemu-101": {"netin": 40000, "netout": 20000}},
            dt_sec=60.0,
        )
        self.assertEqual(len(guests), 2)
        self.assertEqual(guests[0]["vmid"], 101)
        self.assertEqual(guests[0]["cpu_usage"], 25.0)
        self.assertEqual(guests[0]["ram_usage"], 50.0)
        self.assertEqual(guests[0]["rx_kbps"] if "rx_kbps" in guests[0] else guests[0]["net_rx_kbps"], 8.0)
        self.assertEqual(counters["qemu-101"]["netin"], 100000)

    def test_parse_qemu_guest_agent_ips(self) -> None:
        raw = '{"result":[{"name":"lo","ip-addresses":[{"ip-address":"127.0.0.1","ip-address-type":"ipv4"}]},{"name":"eth0","ip-addresses":[{"ip-address":"fe80::1","ip-address-type":"ipv6"},{"ip-address":"10.62.38.220","ip-address-type":"ipv4"}]}]}'
        self.assertEqual(agent._parse_qemu_guest_agent_ips(raw), "10.62.38.220")


if __name__ == "__main__":
    unittest.main()
