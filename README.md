# Network Packet Analyzer

A lightweight, console-based network packet sniffer built with Java using the **Pcap4j** library. This tool interfaces with native OS packet capture engines (`libpcap`/`Npcap`) to intercept, analyze, and format network traffic passing through your machine's network interfaces in real-time.

---

## Key Features

- **Interface Discovery:** Dynamically queries and lists all active, virtual, and system network interfaces (Wi-Fi, Ethernet, Loopback, Docker, etc.).
- **Live Traffic Capture:** Spawns a dedicated capture session running in **Promiscuous Mode** to analyze raw network hardware data frames.
- **Layer 3 Parsing:** Identifies and dissects **IPv4** and **IPv6** packets, extracting metadata fields like Source IP, Destination IP, and Protocol Codes.
- **Layer 4 Analysis:** Handles both **TCP** and **UDP** transport layers, mapping port endpoints and monitoring crucial TCP transaction state flags (`[SYN]`, `[ACK]`, `[FIN]`).

---

## Prerequisites

Because Java runs inside a managed virtual machine (JVM), it cannot talk directly to raw network interfaces without a native operating system binding layer.

### 1. System Requirements
Before running the application, you must install the native packet capture engine corresponding to your operating system:
- **Linux:** `libpcap` (Usually pre-installed, or via `sudo apt install libpcap-dev`)
- **macOS:** `libpcap` (Installed natively by default)
- **Windows:** [Npcap](https://npcap.com/) (Ensure you check the option *"Install Npcap with WinPcap compatibility mode"* during installation)

### 2. Java Environment
- **Java Development Kit (JDK):** Version 25.
- **Build Tool:** Apache Maven.

---

## Project Setup (`pom.xml`)

Your Maven configuration is optimized for Java 25 and includes the `maven-assembly-plugin` to build a fat executable JAR containing all native dependencies.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="[http://maven.apache.org/POM/4.0.0](http://maven.apache.org/POM/4.0.0)"
         xmlns:xsi="[http://www.w3.org/2001/XMLSchema-instance](http://www.w3.org/2001/XMLSchema-instance)"
         xsi:schemaLocation="[http://maven.apache.org/POM/4.0.0](http://maven.apache.org/POM/4.0.0) [http://maven.apache.org/xsd/maven-4.0.0.xsd](http://maven.apache.org/xsd/maven-4.0.0.xsd)">
    <modelVersion>4.0.0</modelVersion>

    <groupId>org.example</groupId>
    <artifactId>NetworkPacketAnalyzer</artifactId>
    <version>1.0-SNAPSHOT</version>

    <properties>
        <maven.compiler.source>25</maven.compiler.source>
        <maven.compiler.target>25</maven.compiler.target>
        <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
    </properties>

    <dependencies>
        <dependency>
            <groupId>org.pcap4j</groupId>
            <artifactId>pcap4j-core</artifactId>
            <version>1.8.2</version>
        </dependency>

        <dependency>
            <groupId>org.pcap4j</groupId>
            <artifactId>pcap4j-packetfactory-static</artifactId>
            <version>1.8.2</version>
        </dependency>
    </dependencies>

    <build>
        <plugins>
            <plugin>
                <groupId>org.apache.maven.plugins</groupId>
                <artifactId>maven-assembly-plugin</artifactId>
                <version>3.7.1</version>
                <configuration>
                    <archive>
                        <manifest>
                            <mainClass>org.example.App</mainClass>
                        </manifest>
                    </archive>
                    <descriptorRefs>
                        <descriptorRef>jar-with-dependencies</descriptorRef>
                    </descriptorRefs>
                </configuration>
                <executions>
                    <execution>
                        <id>make-assembly</id>
                        <phase>package</phase>
                        <goals>
                            <goal>single</goal>
                        </goals>
                    </execution>
                </executions>
            </plugin>
        </plugins>
    </build>
</project>

```
## Compilation & Build
Compile the project and bundle it into an executable runnable archive using maven
```
mvn clean package
```
This generates two files in your ``target/`` directory. For running the application, use the larger file appended with ``-jar-with-dependencies.jar``

## How to Run (Permission Requirements)
Capturing network packets requires raw network card capabilities (``cap_net_raw``).Therefore, this application must be runned with administrative privileges.

**on Linux /macOS:**
```
sudo java -jar target/NetworkPacketAnalyzer-1.0-SNAPSHOT-jar-with-dependencies.jar
```
**on Windows:**
1. Open Command Prompt or PowerShell as Administrator.
2. Run the application:
```
java -jar target\NetworkPacketAnalyzer-1.0-SNAPSHOT-jar-with-dependencies.jar
```

## Code Architecture Breakdown
The program operates inside a linear pipeline consisting of three fundamental lifecycle phases:
```aiignore
[1. Discovery] ---> Lists all available local Network Interfaces via Pcaps.findAllDevs()
       │
[2. Binding]   ---> Promiscuous Mode session initialization on chosen interface name
       │
[3. Extraction]---> Stream-loops payload frames & dissects Layer 3 / Layer 4 metadata
```
Protocol Layer Parsing Logic
- Layer 3 Protocol Switching: Evaluates if a packet contains ``IpV4Packet.class`` or ``IpV6Packet.class``. It extracts network headers safely, dealing natively with structural differences between older and newer IP schemes.
- Layer 4 Protocol Mapping: Safely identifies transport protocols. When a TCP packet is identified, the program reads the individual bits of the TCP control flag register to check for network connection requests (``[SYN]``), termination requests (``[FIN]``), or processing validation (``[ACK]``). When a UDP packet is detected instead, it steps down directly to port endpoints extraction.

## Sample Output Reference
```aiignore
Starting Network Packet Analyzer...
Found network interfaces
- wlp0s20f3 [null ]
- lo [null ]
- enp0s31f6 [null ]

Enter Interface name: wlp0s20f3
Opening network Interface: wlp0s20f3
Listening for live traffic.... Press Ctrl+C to stop.

=============================
[--- PACKET #14 | 88bytes ---]
Source IP:    /192.168.1.178
Destination IP: /192.168.1.1
Protocol:     17 (UDP)
Source Port:   39897
Dest Port:     53
=============================

=============================
[--- PACKET #15 | 3220bytes ---]
Source IP:    /192.168.1.178
Destination IP: /142.251.156.2
Protocol:     6 (TCP)
Source Port:   44228
Dest Port:     443
Flags:         [ACK] 
=============================
```
## LImitations & Notes
- Fixed Termination: The loop breaks automatically after analyzing exactly 50 packets as configured by the current loop logic constraints.
- Terminal Warning Notices: When launching using modern JDKs, you may see a JNA warning regarding restricted native memory mapping access (``sun.misc.Unsafe``). This is standard behavior for low-level Java libraries communicating with native C bindings and does not impact packet collection stability.