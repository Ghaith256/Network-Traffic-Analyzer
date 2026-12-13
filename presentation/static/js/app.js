
function renderPackets(packetList) {
    const tableBody = document.getElementById("packets-body");

    tableBody.textContent = "";

    for (const packet of packetList) {
        const row = document.createElement("tr");

        const sourceCell = document.createElement("td");
        sourceCell.textContent = packet.src_ip;
        row.appendChild(sourceCell);

        const destinationCell = document.createElement("td");
        destinationCell.textContent = packet.dst_ip;
        row.appendChild(destinationCell);

        const protocolCell = document.createElement("td");
        protocolCell.textContent = packet.protocol;
        row.appendChild(protocolCell);

        const sizeCell = document.createElement("td");
        sizeCell.textContent = packet.packet_size;
        row.appendChild(sizeCell);

        tableBody.appendChild(row);
    }
}


function updateStats(data) {
    const totalPacketsElement = document.getElementById("total-packets");

    totalPacketsElement.textContent = data.total_packets;

    const totalBytesElement = document.getElementById("total-bytes");

    totalBytesElement.textContent = data.total_bytes;
    const totalTCPPacketsElement = document.getElementById("tcp-packets");

    totalTCPPacketsElement.textContent = data.tcp_packets;
    const totalNonTCPPacketsElement = document.getElementById("non-tcp-packets");

    totalNonTCPPacketsElement.textContent = data.non_tcp_packets;
}


async function loadStats() {
    try {
        const response = await fetch("../static/mock/stats.json");

        if (!response.ok) {
            throw new Error("Failed to load statistics");
        }

        const data = await response.json();

        updateStats(data);

    } catch (error) {
        console.error("Statistics error:", error);
    }
}

async function loadPackets() {

    try {
        const response = await fetch("../static/mock/packets.json");


        if (!response.ok) {
            throw new Error("Failed to load Packets");
        }

        const data = await response.json();

        renderPackets(data.packets);
    } catch (error) {
        console.error("Packets error:", error);
    }
}

loadStats();
loadPackets();