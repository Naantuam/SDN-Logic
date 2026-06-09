from pox.core import core
import pox.openflow.libopenflow_01 as of

log = core.getLogger()

class LearningSwitch (object):
    def __init__ (self, connection):
        self.connection = connection
        connection.addListeners(self)
        self.mac_to_port = {}

    def resend_packet (self, packet_in, out_port):
        msg = of.ofp_packet_out()
        msg.data = packet_in
        action = of.ofp_action_output(port = out_port)
        msg.actions.append(action)
        self.connection.send(msg)

    def act_like_switch (self, packet, packet_in):
        #Firewall
        
        #source: H2(Red), Dest: H6(Gold)
        #using fixed unicast MAC addresses
        H2_MAC = "d2:13:1c:1b:76:a0"
        H6_MAC = "b8:94:91:62:f1:65"

        if str(packet.src) == H2_MAC and str(packet.dst) == H6_MAC:
            log.warning("FIREWALL BLOCK: H2 -> H6 blocked.")
            return #drop packet, no forwarding

        #L2 Learning
        self.mac_to_port[packet.src] = packet_in.in_port

        if packet.dst in self.mac_to_port:
            port = self.mac_to_port[packet.dst]
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(packet)
            msg.idle_timeout = 10
            msg.hard_timeout = 30
            msg.actions.append(of.ofp_action_output(port = port))
            msg.data = packet_in
            self.connection.send(msg)
        else:
            self.resend_packet(packet_in, of.OFPP_FLOOD)

    def _handle_PacketIn (self, event):
        packet = event.parsed
        if not packet.parsed:
            return
        self.act_like_switch(packet, event.ofp)

def launch ():
    def start_switch (event):
        log.debug("Controlling %s" % (event.connection,))
        LearningSwitch(event.connection)
    core.openflow.addListenerByName("ConnectionUp", start_switch)
