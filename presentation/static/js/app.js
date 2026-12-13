const canvas = document.getElementById("pps-chart");

const ppsChart = new Chart(canvas, {
    type: "line",

    data: {
        labels: [],

        datasets: [{
            label: "Mock PPS",
            data: [],
            borderColor: "#FBBF24"
        }]
    },

    options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,

        plugins: {
            legend: {
                labels: {
                    color: "#F8FAFC"
                }
            }
        },

        scales: {
            x: {
                ticks: {
                    color: "#94A3B8"
                },
                grid: {
                    color: "#3D4255"
                }
            },

            y: {
                beginAtZero: true,

                ticks: {
                    color: "#94A3B8"
                },
                grid: {
                    color: "#3D4255"
                }
            }
        }
    }
});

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

function calculatePPS(previousCount, currentCount, elapsedSeconds) {

    if (currentCount < previousCount || elapsedSeconds <= 0) {
        return null;
    }

    return (currentCount - previousCount) / elapsedSeconds;
}


const MAX_POINTS = 30;
const startTime = performance.now();
let previousTime = startTime;
let mockTotalPackets = 142;

function addMockPoint() {
    const currentTime = performance.now();

    const elapsedSeconds = (currentTime - previousTime) / 1000;

    previousTime = currentTime;

    const previousCount = mockTotalPackets;

    const newPackets = Math.floor(Math.random() * 100);

    mockTotalPackets += newPackets;

    const mockPPS = calculatePPS(
        previousCount,
        mockTotalPackets,
        elapsedSeconds
    );

    // New time label
    const totalElapsed = (currentTime - startTime) / 1000;

    ppsChart.data.labels.push(totalElapsed.toFixed(1) + "s");

    ppsChart.data.datasets[0].data.push(mockPPS);

    if (ppsChart.data.labels.length > MAX_POINTS) {
        ppsChart.data.labels.shift();
        ppsChart.data.datasets[0].data.shift();
    }

    ppsChart.update();
}

setInterval(addMockPoint, 1000);