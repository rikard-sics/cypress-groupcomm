**Codebase for CYPRESS including applications using OSCORE, Group OSCORE, ACE and Group Joining.**

To setup and run the provided applications, follow the steps below. This will start 3 servers and 1 client in one group, and 3 servers and 1 client in another group. The servers and clients all start by first requesting an ACE Token from the Authorization Server, then posting it to the Group Manager and performing the group join procedure. After that they are ready to securely communicate with Group OSCORE in the group.  

**Start the Group Manager**  
OscoreRsServer

**Next start the Authorization Server**  
OscoreAsServer

**Next, start the admin client to create and configure the groups.**  
OscoreAdminClient

**Now start the server applications:**  
OscoreAsRsClient -name Server1  
OscoreAsRsClient -name Server2  
OscoreAsRsClient -name Server3  
OscoreAsRsClient -name Server4  
OscoreAsRsClient -name Server5  
OscoreAsRsClient -name Server6  

**Next, start the first client. It will listen to commands from command line input.**  
OscoreAsRsClient -name Client1

**Then start the second client. It will listen to commands from command line input.**  
OscoreAsRsClient -name Client2

**Full list of command line parameters:**  
The following is the full list of command line parameters supported by the OscoreAsRsClient application:  
*Usage: [ -name Name ] [ -gm URI ] [ -as URI ] [ -delay Seconds ] [ -check Seconds ] [ -pause true|false ] [ -yggio true|false ] [ -interface Name ] [ -ip Address ] [ -proxy URI ] [ -help ]*
- *-name*: Name/Role of this peer
- *-gm*: Group Manager base URI
- *-as*: Authorization Server base URI
- *-delay*: - Delay in seconds before starting
- *-check*: - Interval in seconds for checking that the Group Manager still knows this peer, see below (default: 0, no checking)
- *-pause*: - Enable pausing during execution, for demonstrations (default: true)
- *-yggio*: - Run in Yggio mode, see below (default: false)
- *-interface*: - Name of the network interface to use for multicast listening (default: picked automatically). Used by the servers in Yggio mode.
- *-ip*: - IP address to bind to for multicast sending (default: picked automatically). Used by the clients in Yggio mode.
- *-proxy*: - URI of the proxy that Client2 sends its requests to, see below (default: none, requests are sent to the group directly)
- *-help*: - Print help

If the Group Manager or Authorization Server are running on a different host, the options *-gm* and *-as* can be used.  

The OscoreAdminClient supports the *-check* parameter, with an interval in seconds. With it, the admin client keeps running after it has created the groups. It then checks at that interval that the groups exist at the Group Manager, and creates them again if they do not, for instance after a restart of the Group Manager. Without it, the admin client creates the groups once and ends.  
Example: OscoreAdminClient -check 60  

The OscoreAsRsClient also supports the *-check* parameter. With it, a group member checks at that interval that the Group Manager still knows it. If not, for instance after a restart of the Group Manager, the member joins its group again and starts using the new keys, without having to be restarted. While the Group Manager does not answer, the member keeps using its current keys. This should be used together with *-check* on the OscoreAdminClient, which creates the groups again.  
Example: OscoreAsRsClient -name Server1 -check 60  

Furthermore, the OscoreAsServer supports the *-db* parameter to indicate a connection string for the database.  
Example: "mysql://root:password@localhost:3306"  

**Pausing**  
With pausing enabled, Client2 and the OscoreAdminClient stop before each step and wait for ENTER to be pressed. Start them with *-pause false* to let them run without stopping. The OscoreAdminClient also supports the *-gm*, *-as*, *-delay* and *-help* parameters.  

**Yggio mode**  
Started with *-yggio true*, the servers and clients exchange simulated sensor values instead of taking commands from command line input, and the values are published to Yggio:  
- Server1, Server2 and Server3 provide temperature and CO2 values. Server4, Server5 and Server6 provide humidity and air pressure values.
- Every 2 minutes, each client sends a request to the servers in its group. Every response is published over MQTT to the Yggio staging server.
- The published message is the response from the server, with the response time and payload size added.
- The clients read the MQTT password from the file *mqttpw.txt*, in the folder they are started from.

Example:  
OscoreAsRsClient -name Server1 -yggio true -interface eth0  
OscoreAsRsClient -name Client1 -yggio true -ip 192.168.0.10  

**Proxy**  
Client2 can send its requests to a proxy, instead of sending them to the group directly. The GroupcommProxy forwards each request to the servers using multicast, and returns the response of every server to Client2. Group OSCORE is still used end-to-end between Client2 and the servers, so the proxy cannot read the requests and responses.
- Only Client2 can use the proxy. They communicate using DTLS with a pre-shared key.
- Both read the key from the file *proxypsk.txt*, in the folder they are started from.
- The GroupcommProxy supports the *-port* parameter to set the port it listens on (default: 5684).

Example:  
GroupcommProxy  
OscoreAsRsClient -name Client2 -proxy coaps://localhost:5684  

**Relevant documentation**  
https://datatracker.ietf.org/doc/rfc8613/  
https://datatracker.ietf.org/doc/rfc9200/  
https://datatracker.ietf.org/doc/draft-ietf-core-oscore-groupcomm/  
https://datatracker.ietf.org/doc/draft-ietf-core-groupcomm-proxy/  
https://datatracker.ietf.org/doc/draft-ietf-ace-key-groupcomm-oscore/
