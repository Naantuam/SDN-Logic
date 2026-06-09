from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import EthAddr

log = core.getLogger()

class L2Switch(object):
    def __init__(self, connection):
        self.connection = connection
        self.mac_to_port = {}  # MAC -> (port, switch)
        connection.addListeners(self)
        
        # Define blocked MAC pairs (H2 to H6)
        self.blocked_pairs = {
            (EthAddr("00:00:00:00:00:02"), EthAddr("00:00:00:00:00:06")),
            (EthAddr("00:00:00:00:00:06"), EthAddr("00:00:00:00:00:02"))
        }

    def _handle_PacketIn(self, event):
        packet = event.parsed
        if not packet.parsed:
            log.warning("Ignoring incomplete packet")
            return

        # Learn source MAC address and port
        self.mac_to_port[packet.src] = (event.port, self.connection)
        log.debug("Learned: %s -> port %s" % (packet.src, event.port))

        # Check if this packet should be blocked
        if (packet.src, packet.dst) in self.blocked_pairs:
            log.info("Blocking traffic from %s to %s" % (packet.src, packet.dst))
            self.drop_packet(event)
            return

        # If destination is known, forward; otherwise flood
        if packet.dst in self.mac_to_port:
            port, switch = self.mac_to_port[packet.dst]
            if switch == self.connection:  # Same switch
                log.debug("Forwarding %s -> %s to port %s" % (packet.src, packet.dst, port))
                self.forward_packet(event, port)
            else:
                # Destination is on different switch - flood
                self.flood_packet(event)
        else:
            # Destination unknown - flood
            self.flood_packet(event)

    def forward_packet(self, event, out_port):
        """Install flow rule and forward packet"""
        packet = event.parsed
        msg = of.ofp_flow_mod()
        msg.match = of.ofp_match.from_packet(packet, event.port)
        msg.idle_timeout = 10
        msg.hard_timeout = 30
        msg.actions.append(of.ofp_action_output(port=out_port))
        msg.buffer_id = event.ofp.buffer_id
        self.connection.send(msg)

    def flood_packet(self, event):
        """Flood packet to all ports except input port"""
        msg = of.ofp_packet_out()
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        msg.buffer_id = event.ofp.buffer_id
        msg.in_port = event.port
        self.connection.send(msg)

    def drop_packet(self, event):
        """Drop packet and install blocking flow rule"""
        packet = event.parsed
        msg = of.ofp_flow_mod()
        msg.match = of.ofp_match.from_packet(packet, event.port)
        msg.idle_timeout = 10
        msg.hard_timeout = 30
        # No actions means drop
        msg.buffer_id = event.ofp.buffer_id
        self.connection.send(msg)

class SDNController(object):
    def __init__(self):
        core.openflow.addListeners(self)

    def _handle_ConnectionUp(self, event):
        log.info("Switch %s connected" % event.connection)
        L2Switch(event.connection)

def launch():
    core.registerNew(SDNController)
    log.info("L2 Learning Switch with H2-H6 blocking started")