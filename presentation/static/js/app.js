const API_BASE_URL = "http://127.0.0.1:8000";
const canvas = document.getElementById("pps-chart");

const ppsChart = new Chart(canvas, {
    type: "line",

    data: {
        labels: [],

        datasets: [{
            label: "PPS",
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

function showPacketsMessage(message) {
    const tableBody = document.getElementById("packets-body");
    tableBody.textContent = "";

    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = 4;
    cell.textContent = message;

    row.appendChild(cell);
    tableBody.appendChild(row);

}

function showFlowsMessage(message) {
    const tableBody = document.getElementById("flows-body");
    tableBody.textContent = "";

    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = 7;
    cell.textContent = message;

    row.appendChild(cell);
    tableBody.appendChild(row);
}

function formatEndpoint(ip, port) {
    if (ip == null) {
        return "-";
    }
    if (port === null) {
        return ip;
    }
    if (ip.includes(":")) {
        return `[${ip}]:${port}`;
    }

    return `${ip}:${port}`;

}

function renderPackets(packetList) {
    const tableBody = document.getElementById("packets-body");

    tableBody.textContent = "";

    if (packetList.length === 0) {
        showPacketsMessage("No Packets Captured Yet.");
        return;
    }


    for (const packet of packetList) {
        const row = document.createElement("tr");

        const sourceCell = document.createElement("td");
        sourceCell.textContent = packet.src_ip ?? "-";
        row.appendChild(sourceCell);

        const destinationCell = document.createElement("td");
        destinationCell.textContent = packet.dst_ip ?? "-";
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

function renderFlows(flowList) {
    const tableBody = document.getElementById("flows-body");
    tableBody.textContent = "";

    if (flowList.length === 0) {

        showFlowsMessage("No Active Flows.");
        return;
    }

    for (const flow of flowList) {
        const row = document.createElement("tr");

        const sourceCell = document.createElement("td");
        sourceCell.textContent = formatEndpoint(flow.src_ip, flow.src_port);
        row.appendChild(sourceCell);

        const destinationCell = document.createElement("td");
        destinationCell.textContent = formatEndpoint(flow.dst_ip, flow.dst_port);
        row.appendChild(destinationCell);

        const protocolCell = document.createElement("td");
        protocolCell.textContent = flow.protocol;
        row.appendChild(protocolCell);

        const packetCountCell = document.createElement("td");
        packetCountCell.textContent = flow.packet_count;
        row.appendChild(packetCountCell);

        const byteCountCell = document.createElement("td");
        byteCountCell.textContent = flow.byte_count;
        row.appendChild(byteCountCell);

        const durationCell = document.createElement("td");
        durationCell.textContent = flow.duration;
        row.appendChild(durationCell);

        const tcpFlagsCell = document.createElement("td");
        tcpFlagsCell.textContent = flow.tcp_flags ?? "-";
        row.appendChild(tcpFlagsCell);


        tableBody.appendChild(row);
    }
}


function updateStats(data) {
    const totalPacketsElement = document.getElementById("total-packets");

    totalPacketsElement.textContent = data.total_packets ?? "-";

    const totalBytesElement = document.getElementById("total-bytes");

    totalBytesElement.textContent = data.total_bytes ?? "-";
    const totalTCPPacketsElement = document.getElementById("tcp-packets");

    totalTCPPacketsElement.textContent = data.tcp_packets ?? "-";
    const totalNonTCPPacketsElement = document.getElementById("non-tcp-packets");

    totalNonTCPPacketsElement.textContent = data.non_tcp_packets ?? "-";
}

function updateFlowCount(totalActive) {
    const flowCountElement = document.getElementById("total-active-flows");

    flowCountElement.textContent = totalActive ?? "-";
}

function updateCaptureStatus(isRunning) {

    const statusElement = document.getElementById("capture-status");

    if (isRunning) {
        statusElement.textContent = "Capture Running";
        statusElement.style.color = "#22C55E";
    } else {
        statusElement.textContent = "Capture Stopped";
        statusElement.style.color = "#F59E0B";
    }
}

async function loadStats() {
    try {
        const response = await fetch(`${API_BASE_URL}/api/stats`);

        if (!response.ok) {
            throw new Error("Failed to load statistics");
        }

        const data = await response.json();

        updateStats(data);
        updateCaptureStatus(data.sniffer_running);
        if (data.sniffer_running) {
            updateLivePPS(data.total_packets);
        } else {
            previousLiveCount = null;
            previousLiveTime = null;

            addPPSPoint(null, performance.now());
        }

    } catch (error) {
        console.error("Statistics error:", error);

        previousLiveCount = null;
        previousLiveTime = null;

        addPPSPoint(null, performance.now());

        const statusElement = document.getElementById("capture-status");
        statusElement.textContent = "Backend API Error";
        statusElement.style.color = "#EF4444";

        updateStats({});
    }
}

async function loadPackets() {

    try {
        const response = await fetch(`${API_BASE_URL}/api/packets?limit=50`);


        if (!response.ok) {
            throw new Error("Failed to load Packets");
        }

        const data = await response.json();

        renderPackets(data.packets);
    } catch (error) {
        console.error("Packets error:", error);
        showPacketsMessage("Unable to load packets.");
    }
}

async function loadFlows() {
    try {
        const response = await fetch(`${API_BASE_URL}/api/flows?limit=50`);

        if (!response.ok) {
            throw new Error("Failed to load flows");
        }

        const data = await response.json();

        updateFlowCount(data.total_active);
        renderFlows(data.flows);

    } catch (error) {
        console.error("Flows error:", error);

        updateFlowCount(null);
        showFlowsMessage("Unable to load flows.");
    }
}



function calculatePPS(previousCount, currentCount, elapsedSeconds) {

    if (currentCount < previousCount || elapsedSeconds <= 0) {
        return null;
    }

    return (currentCount - previousCount) / elapsedSeconds;
}


const MAX_POINTS = 30;
const startTime = performance.now();

let previousLiveCount = null;
let previousLiveTime = null;


function addPPSPoint(pps, currentTime) {
    const totalElapsed = (currentTime - startTime) / 1000;

    ppsChart.data.labels.push(totalElapsed.toFixed(1) + "s");

    ppsChart.data.datasets[0].data.push(pps);

    if (ppsChart.data.labels.length > MAX_POINTS) {
        ppsChart.data.labels.shift();
        ppsChart.data.datasets[0].data.shift();
    }

    ppsChart.update();
}

function updateLivePPS(currentCount) {

    const currentTime = performance.now();

    if (previousLiveCount !== null) {

        const elapsedSeconds = (currentTime - previousLiveTime) / 1000;

        const pps = calculatePPS(previousLiveCount, currentCount, elapsedSeconds);

        addPPSPoint(pps, currentTime);
    }

    previousLiveCount = currentCount;
    previousLiveTime = currentTime;
}



async function pollDashboard() {
    try {
        await loadStats();
        await loadPackets();
        await loadFlows();
    } catch (error) {
        console.error("Polling error:", error);
    } finally {
        setTimeout(pollDashboard, 1000);
    }
}
pollDashboard();