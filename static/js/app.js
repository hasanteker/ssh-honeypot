// Global variables
let map;
let markerGroup;
let usernamesChart;
let passwordsChart;
let loggedLogs = new Set(); // To track logs we have already rendered

// Initialize Leaflet Map
function initMap() {
    // Center at coordinates (0, 0) with a low zoom level for world view
    map = L.map('map', {
        zoomControl: true,
        attributionControl: false
    }).setView([20, 0], 2);

    // CartoDB Dark Matter Tiles (Clean, modern dark map)
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        maxZoom: 19
    }).addTo(map);

    markerGroup = L.layerGroup().addTo(map);
}

// Initialize Charts
function initCharts() {
    const chartOptions = {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                display: false
            }
        },
        scales: {
            x: {
                grid: {
                    color: 'rgba(255, 255, 255, 0.05)'
                },
                ticks: {
                    color: '#8c9bb4',
                    precision: 0
                }
            },
            y: {
                grid: {
                    display: false
                },
                ticks: {
                    color: '#f0f3f8',
                    font: {
                        family: "'Share Tech Mono', monospace"
                    }
                }
            }
        }
    };

    // Usernames Chart
    const ctxUsernames = document.getElementById('usernamesChart').getContext('2d');
    usernamesChart = new Chart(ctxUsernames, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: 'rgba(0, 240, 255, 0.6)',
                borderColor: '#00f0ff',
                borderWidth: 1,
                borderRadius: 4
            }]
        },
        options: chartOptions
    });

    // Passwords Chart
    const ctxPasswords = document.getElementById('passwordsChart').getContext('2d');
    passwordsChart = new Chart(ctxPasswords, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: 'rgba(255, 42, 95, 0.6)',
                borderColor: '#ff2a5f',
                borderWidth: 1,
                borderRadius: 4
            }]
        },
        options: chartOptions
    });
}

// Fetch all dashboard data from API
async function refreshDashboard() {
    try {
        await Promise.all([
            updateStats(),
            updateRecentLogs(),
            updateCharts(),
            updateCommands(),
            updateMap(),
            updateMalwareTable()
        ]);
    } catch (error) {
        console.error("Error refreshing dashboard:", error);
    }
}

// Helper to animate number counting
function animateCounter(elementId, targetValue) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const startValue = parseInt(el.innerText) || 0;
    if (startValue === targetValue) return;
    
    const duration = 800; // ms
    const startTime = performance.now();

    function updateCounter(currentTime) {
        const elapsedTime = currentTime - startTime;
        if (elapsedTime >= duration) {
            el.innerText = targetValue;
        } else {
            const progress = elapsedTime / duration;
            const currentValue = Math.floor(startValue + progress * (targetValue - startValue));
            el.innerText = currentValue;
            requestAnimationFrame(updateCounter);
        }
    }
    requestAnimationFrame(updateCounter);
}

// Update Top stats cards
async function updateStats() {
    const response = await fetch('/api/stats');
    const stats = await response.json();
    
    animateCounter('stat-total-attempts', stats.total_attempts);
    animateCounter('stat-unique-ips', stats.unique_ips);
    animateCounter('stat-total-commands', stats.total_commands);
    animateCounter('stat-total-malware', stats.total_malware || 0);
}

// Update Live Threat Feed
async function updateRecentLogs() {
    const response = await fetch('/api/recent');
    const logs = await response.json();
    const feedContainer = document.getElementById('live-feed');
    
    if (logs.length === 0) {
        return;
    }

    // Remove placeholder if present
    const placeholder = feedContainer.querySelector('.feed-placeholder');
    if (placeholder) placeholder.remove();

    // Loop through logs and prepend new ones
    let addedAny = false;
    logs.reverse().forEach(log => {
        if (!loggedLogs.has(log.id)) {
            loggedLogs.add(log.id);
            addedAny = true;
            
            const logItem = document.createElement('div');
            logItem.className = 'log-item';
            
            // Format location string
            let locationStr = "Unknown Location";
            if (log.country && log.country !== "Unknown") {
                locationStr = log.city && log.city !== "Unknown" ? `${log.city}, ${log.country}` : log.country;
            }

            logItem.innerHTML = `
                <div class="log-header">
                    <span class="log-ip"><i class="fa-solid fa-skull-crossbones"></i> ${log.ip_address}</span>
                    <span class="log-time">${log.timestamp}</span>
                </div>
                <div class="log-details">
                    <span class="log-detail-badge"><strong>USER:</strong> ${escapeHtml(log.username)}</span>
                    <span class="log-detail-badge"><strong>PASS:</strong> ${escapeHtml(log.password)}</span>
                </div>
                <div class="log-location">
                    <i class="fa-solid fa-location-dot"></i> ${locationStr}
                </div>
            `;
            
            // Prepend to top of feed
            feedContainer.insertBefore(logItem, feedContainer.firstChild);
        }
    });

    // Limit elements to 100 to prevent page bloat
    while (feedContainer.children.length > 100) {
        feedContainer.removeChild(feedContainer.lastChild);
    }
}

// Update charts with Top credentials data
async function updateCharts() {
    const response = await fetch('/api/top-credentials');
    const data = await response.json();
    
    // Top Usernames
    const usernameLabels = data.usernames.map(x => x.username || "(empty)");
    const usernameCounts = data.usernames.map(x => x.count);
    
    usernamesChart.data.labels = usernameLabels;
    usernamesChart.data.datasets[0].data = usernameCounts;
    usernamesChart.update();

    // Top Passwords
    const passwordLabels = data.passwords.map(x => x.password || "(empty)");
    const passwordCounts = data.passwords.map(x => x.count);
    
    passwordsChart.data.labels = passwordLabels;
    passwordsChart.data.datasets[0].data = passwordCounts;
    passwordsChart.update();
}

// Update captured commands list
async function updateCommands() {
    const response = await fetch('/api/commands');
    const commands = await response.json();
    const commandLog = document.getElementById('command-log');
    
    if (commands.length === 0) {
        return;
    }

    const placeholder = commandLog.querySelector('.feed-placeholder');
    if (placeholder) placeholder.remove();
    
    // Clear and redraw commands list
    commandLog.innerHTML = '';
    
    commands.forEach(item => {
        const commandItem = document.createElement('div');
        commandItem.className = 'command-item';
        
        commandItem.innerHTML = `
            <div class="command-meta">
                <span><i class="fa-solid fa-terminal"></i> Command</span>
                <span>executed ${item.count} times</span>
            </div>
            <div class="command-text">${escapeHtml(item.command)}</div>
        `;
        
        commandLog.appendChild(commandItem);
    });
}

// Draw red glowing attack circles on the Map
async function updateMap() {
    const response = await fetch('/api/geo-data');
    const geoData = await response.json();
    
    markerGroup.clearLayers();
    
    geoData.forEach(item => {
        // Red glowing pulsing circle marker
        const circle = L.circleMarker([item.latitude, item.longitude], {
            radius: Math.min(6 + item.count * 0.5, 20), // Scale with attack count
            fillColor: '#ff2a5f',
            color: '#ff2a5f',
            weight: 1,
            opacity: 0.8,
            fillOpacity: 0.5
        });
        
        // Tooltip description
        const tooltipText = `
            <div style="font-family: 'Inter', sans-serif; font-size:12px; color:#ffffff;">
                <strong style="color:#00f0ff;">${item.city}, ${item.country}</strong><br>
                Saldırı Sayısı: <strong style="color:#ff2a5f;">${item.count}</strong>
            </div>
        `;
        
        circle.bindTooltip(tooltipText, {
            direction: 'top',
            className: 'leaflet-tooltip-dark'
        });
        
        markerGroup.addLayer(circle);
    });
}

// Utility to escape user-input HTML tags
function escapeHtml(text) {
    if (!text) return "";
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return text.replace(/[&<>"']/g, function(m) { return map[m]; });
}

// Fetch and render malware table rows
async function updateMalwareTable() {
    const response = await fetch('/api/malware');
    const malwareList = await response.json();
    const tableBody = document.getElementById('malware-table-body');
    if (!tableBody) return;
    
    if (malwareList.length === 0) {
        tableBody.innerHTML = `<tr><td colspan="5" class="table-placeholder">No malware samples captured yet.</td></tr>`;
        return;
    }
    
    tableBody.innerHTML = '';
    malwareList.forEach(item => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${item.timestamp}</td>
            <td class="mono-text">${item.ip_address}</td>
            <td style="word-break: break-all;"><a href="${escapeHtml(item.url)}" target="_blank" style="color: var(--neon-blue); text-decoration: none;">${escapeHtml(item.url)}</a></td>
            <td>${escapeHtml(item.file_path)}</td>
            <td class="hash-text" title="${item.sha256}">${item.sha256.substring(0, 16)}...</td>
        `;
        tableBody.appendChild(row);
    });
}


// App bootstrapping
window.addEventListener('DOMContentLoaded', () => {
    initMap();
    initCharts();
    
    // Initial fetch
    refreshDashboard();
    
    // Poll updates every 5 seconds
    setInterval(refreshDashboard, 5000);
});
