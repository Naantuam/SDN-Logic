from pox.core import core
from pox.openflow import *
from pox.lib.packet import packet
from pox.lib.addresses import EthAddr

log = core.getLogger()

class LearningSwitch (object):
    def __init__(self, connection):
        self.connection = connection
        self.mac_to_port = {}
        connection.addListeners(self)

    def _handle_PacketIn(self, event):
        packet = event.parsed
        if packet.type == packet.ARP:
            self.handle_arp(packet, event)
        else:
            self.handle_ip_packet(packet, event)

    def handle_arp(self, packet, event):
        
        pass

    def handle_ip_packet(self, packet, event):
        
        self.mac_to_port[packet.src] = event.port

        
        if packet.src == EthAddr("D3:13:1C:1B:76:A0") and packet.dst == EthAddr("B9:94:91:62:F1:65"):
            log.info(f"Dropped packet from {packet.src} to {packet.dst}")
            return  
        
        if packet.dst in self.mac_to_port:
            self.install_flow(event, packet.dst)
        else:
            self.flood(event)

    def install_flow(self, event, dst_mac):
        
        msg = of.ofp_flow_mod()
        msg.match = of.ofp_match(dl_dst=EthAddr(dst_mac))
        msg.actions.append(of.ofp_action_output(port=self.mac_to_port[EthAddr(dst_mac)]))
        self.connection.send(msg)

    def flood(self, event):
        
        msg = of.ofp_packet_out()
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        msg.data = event.ofp
        self.connection.send(msg)

def launch():
    core.openflow.addListenerByName("ConnectionUp", _handle_ConnectionUp)

def _handle_ConnectionUp(event):
    log.info("Switch %s has connected", event.dpid)
    LearningSwitch(event.connection)
