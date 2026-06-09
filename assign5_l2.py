# assign5_l2.py
#
# SDN Assignment 5 — L2 Learning Switch with Security Policy:
# Drop all packets from H2 → H6 based on MAC addresses.
#
# Works with POX and OpenFlow 1.0 switches (Mininet default).

from pox.core import core
import pox.openflow.libopenflow_01 as of

log = core.getLogger()

# Assignment-specified MAC addresses (lowercase)
H2_MAC = "d3:13:1c:1b:76:a0"
H6_MAC = "b9:94:91:62:f1:65"


class LearningSwitch(object):
    """
    A simple L2 learning switch implemented at the controller.
    Learns src_mac → port mappings.
    For known dst_mac, installs flow → forwards.
    For unknown dst_mac, floods.
    Extra requirement:
       Drop all traffic from H2_MAC → H6_MAC.
    """

    def __init__(self, connection):
        self.connection = connection
        self.mac_to_port = {}
        connection.addListeners(self)
        log.info("Learning switch initialized for %s", connection)

    def _handle_PacketIn(self, event):
        packet = event.parsed
        in_port = event.port

        if not packet.parsed:
            log.warning("Ignoring incomplete packet")
            return

        src = str(packet.src).lower()
        dst = str(packet.dst).lower()

        # 1) Learn the MAC → port mapping
        self.mac_to_port[src] = in_port

        # 2) Special DROP rule: H2 → H6
        if src == H2_MAC and dst == H6_MAC:
            log.info("Dropping traffic from H2 (%s) to H6 (%s)", src, dst)

            fm = of.ofp_flow_mod()
            fm.match.dl_src = packet.src
            fm.match.dl_dst = packet.dst
            # No actions → drop
            self.connection.send(fm)
            return

        # 3) Learning-switch forwarding logic
        if dst in self.mac_to_port:
            out_port = self.mac_to_port[dst]

            # Install flow entry
            fm = of.ofp_flow_mod()
            fm.match = of.ofp_match.from_packet(packet, in_port)
            fm.idle_timeout = 10
            fm.hard_timeout = 30
            fm.actions.append(of.ofp_action_output(port=out_port))
            self.connection.send(fm)

            # Send first packet along path
            po = of.ofp_packet_out()
            po.data = event.ofp
            po.actions.append(of.ofp_action_output(port=out_port))
            po.in_port = in_port
            self.connection.send(po)

            log.debug("Learned dst %s → port %s", dst, out_port)

        else:
            # Destination unknown → FLOOD
            po = of.ofp_packet_out()
            po.data = event.ofp
            po.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
            po.in_port = in_port
            self.connection.send(po)

            log.debug("Flooding unknown destination %s", dst)


def launch():
    """
    POX entry point: invoked via:
       ./pox.py log.level --DEBUG assign5_l2
    """
    def start(event):
        LearningSwitch(event.connection)

    core.openflow.addListenerByName("ConnectionUp", start)
    log.info("Assign5 L2 switch controller loaded.")
