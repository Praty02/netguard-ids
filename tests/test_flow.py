from netguard.features import FEATURES
from netguard.flow import FlowTracker, PacketInfo


def pkt(ts, src="10.0.0.2", dst="10.0.0.1", sport=5000, dport=80, length=60, flags="A", window=0):
    return PacketInfo(ts, src, dst, sport, dport, 6, length, flags, window)


def test_tcp_handshake_and_close_produces_one_flow():
    t = FlowTracker()
    assert t.add(pkt(0.0, flags="S", window=64240)) == []
    assert t.add(pkt(0.1, src="10.0.0.1", dst="10.0.0.2", sport=80, dport=5000, flags="SA")) == []
    assert t.add(pkt(0.2, length=500, flags="PA")) == []
    done = t.add(pkt(0.5, flags="FA"))
    assert len(done) == 1
    f = done[0].features()
    assert set(f) == set(FEATURES)
    assert f["fwd_packets"] == 3 and f["bwd_packets"] == 1
    assert f["fwd_bytes"] == 620
    assert f["syn_flag_count"] == 2 and f["fin_flag_count"] == 1 and f["psh_flag_count"] == 1
    assert f["init_win_bytes_fwd"] == 64240
    assert abs(f["flow_duration"] - 500_000) < 1
    assert f["dst_port"] == 80
    assert t.active == {}


def test_idle_timeout_expires_flows():
    t = FlowTracker(idle_timeout=5)
    t.add(pkt(0.0, flags="S"))
    done = t.add(pkt(10.0, sport=6000, flags="S"))
    assert len(done) == 1 and done[0].sport == 5000
    assert len(t.flush()) == 1


def test_rst_closes_flow_like_a_port_scan():
    t = FlowTracker()
    t.add(pkt(0.0, dport=23, flags="S"))
    done = t.add(pkt(0.0001, src="10.0.0.1", dst="10.0.0.2", sport=23, dport=5000, flags="RA"))
    assert len(done) == 1
    f = done[0].features()
    assert f["rst_flag_count"] == 1 and f["fwd_packets"] == 1
