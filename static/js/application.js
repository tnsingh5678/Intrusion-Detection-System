$(document).ready(function(){
    var socket = io.connect('http://' + document.domain + ':' + location.port + '/test', {
        transports: ['websocket', 'polling']
    });
    var messages_received = [];

    var ctx = document.getElementById("myChart").getContext('2d');
    var myChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                label: 'IP Counts',
                data: [],
                backgroundColor: 'rgba(54, 162, 235, 0.6)',
                borderColor: 'rgba(54, 162, 235, 1)',
                borderWidth: 1
            }]
        },
        options: {
            legend: { display: false },
            scales: {
                yAxes: [{
                    ticks: { beginAtZero:true }
                }]
            }
        }
    });

    socket.on('connect', function() {
    console.log('Connected to server');
    });
    socket.on('connect_error', (err) => {
        console.error('Connection failed:', err);
    });

    socket.on('newresult', function(msg) {
        console.log("Received result", msg.result);
        if (!msg || !msg.result) {
            console.error("Received empty or malformed message.");
            return;
        }

        if (messages_received.length >= 10) {
            messages_received.shift();
        }
        messages_received.push(msg.result);

        // Build table headers
        var messages_string = '<tr><th>Flow ID</th><th>Src IP</th><th>Src Port</th><th>Dst IP</th><th>Dst Port</th><th>Protocol</th><th>Flow start time</th><th>Flow last seen</th><th>App name</th><th>PID</th><th>Prediction</th><th>Prob</th><th>Risk</th><th>Details</th></tr>';

        // Fill table rows
        for (var i = messages_received.length - 1; i >= 0; i--) {
            messages_string += '<tr>';
            for (var j = 0; j < messages_received[i].length; j++) {
                messages_string += '<td>' + messages_received[i][j].toString() + '</td>';
            }
            messages_string += '<td><a href="/flow-detail?flow_id=' + messages_received[i][0].toString() + '">Detail</a></td></tr>';
        }
        $('#details').html(messages_string);

        // Update chart data
        if (msg.ips && Array.isArray(msg.ips)) {
            myChart.data.labels = msg.ips.map(ip => ip.SourceIP);
            myChart.data.datasets[0].data = msg.ips.map(ip => ip.count);
            myChart.update();
        }
    });
});
