package org.example;
import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;
import java.util.*;


public class App {

    public static void main(String [] args) throws PcapNativeException {
        System.out.println("Starting Network Packet Analyzer...");
        try{

            List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();
            System.out.println("Found network interfaces");
            for (PcapNetworkInterface dev : allDevs){
                System.out.println("- "+ dev.getName() + " [" + dev.getDescription() + " ]");
            }

        }catch(Exception e){

            System.err.println("Error accessing network interface: " + e.getMessage());
            e.printStackTrace();
        }

        Scanner input = new Scanner(System.in);
        System.out.print("Enter Interface name: ");
        String targetInterface = input.nextLine();

        int snapshotLength = 65536; //Max bytes to capture per packet
        int timeoutMillis = 10; // Read timeout

        System.out.println("Opening network Interface: "+ targetInterface);

        try{
            PcapNetworkInterface nif = Pcaps.getDevByName(targetInterface);
            if (nif == null){
                System.err.println("Could not find interface "+ targetInterface);
                return;
            }


            //OOpen Live handle to listen to traffic
            try(PcapHandle handle  = nif.openLive(snapshotLength, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, timeoutMillis))
            {
                System.out.println("Listening for live traffic.... Press Ctrl+C to stop.");

                int packetCount = 0;
                while (packetCount < 50)
                {
                    Packet packet = handle.getNextPacket();
                    if (packet != null)
                    {
                        packetCount++;
                        System.out.println("\n=============================");
                        System.out.println("[--- PACKET #"+ packetCount + " | " + packet.length() + "bytes ---]");

                        //Extract Layer 3 (IP Layer)

                        if(packet.contains(org.pcap4j.packet.IpV4Packet.class)){
                            org.pcap4j.packet.IpV4Packet ipV4Packet = packet.get(org.pcap4j.packet.IpV4Packet.class);
                            System.out.println("Source IP:   " + ipV4Packet.getHeader().getSrcAddr());
                            System.out.println("Destination IP: "+ ipV4Packet.getHeader().getDstAddr());
                            System.out.println("Protocol:    "+ ipV4Packet.getHeader().getProtocol());
                        }else if(packet.contains(org.pcap4j.packet.IpV6Packet.class)){
                            org.pcap4j.packet.IpV6Packet ipV6Packet = packet.get(org.pcap4j.packet.IpV6Packet.class);
                            System.out.println("Protocol:        IPv6");
                            System.out.println("Source IP:       " + ipV6Packet.getHeader().getSrcAddr());
                            System.out.println("Destination IP:  " + ipV6Packet.getHeader().getDstAddr());
                        }else{
                            System.out.println("Outer Class:   "+ packet.getClass().getSimpleName());
                            if(packet.getPayload() !=  null){
                                System.out.println("PayLoad Class:  "+packet.getPayload().getClass().getSimpleName());
                            }
                        }

                        //Extract Layer 4 (TCP Layer)
                        if(packet.contains(org.pcap4j.packet.TcpPacket.class)){
                            org.pcap4j.packet.TcpPacket tcpPacket = packet.get(org.pcap4j.packet.TcpPacket.class);
                            System.out.println("Source Port:   "+ tcpPacket.getHeader().getSrcPort().valueAsString());
                            System.out.println("Dest Port: " + tcpPacket.getHeader().getDstPort().valueAsString());
                            System.out.println("Flags:    "+ (tcpPacket.getHeader().getSyn() ? "[SYN] ": "")
                                                            + (tcpPacket.getHeader().getAck() ? "[ACK] " : "")
                                                            +   (tcpPacket.getHeader().getFin() ? "[FIN] ": ""));
                        }

                        //Extract Layer 4 (UDP Layer alternative)

                        else if(packet.contains(org.pcap4j.packet.UdpPacket.class)){
                            org.pcap4j.packet.UdpPacket udpPacket = packet.get(org.pcap4j.packet.UdpPacket.class);
                            System.out.println("Source Port:   "+ udpPacket.getHeader().getSrcPort().valueAsString());
                            System.out.println("Dest Port:     "+ udpPacket.getHeader().getDstPort().valueAsString());

                        }

                        System.out.println("=============================");
                    }
                }
            }
        } catch (NotOpenException e) {
            System.err.println("An error occurred during capture: "+ e.getMessage());
            e.printStackTrace();
        }


        input.close();
    }
}
