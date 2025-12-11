# CORRECT WAY: Monkey-patching must be the VERY FIRST import and command.
import eventlet
eventlet.monkey_patch()

# NOW, we can safely import everything else.
import time
from flask import Flask, render_template
from flask_socketio import SocketIO

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
# We are still explicit about using eventlet for clarity
socketio = SocketIO(app, async_mode='eventlet', cors_allowed_origins="*")

# The background thread remains the same
def background_thread():
    count = 0
    while True:
        socketio.sleep(1) # This sleep is compatible with eventlet
        count += 1
        socketio.emit('counter_event', {'count': count})
        print(f"Emitted count: {count}")

# The route to serve the page remains the same
@app.route('/')
def index():
    # Note: Flask will look for this file in a 'templates' subfolder
    return render_template('test_client.html')

# The connect handler remains the same
@socketio.on('connect')
def test_connect():
    print('Client connected, starting background thread...')
    # Use a simple global flag to ensure the thread only starts once
    if not hasattr(app, 'background_thread_started'):
        socketio.start_background_task(target=background_thread)
        app.background_thread_started = True

if __name__ == '__main__':
    print("Starting server with eventlet at http://127.0.0.1:5000")
    socketio.run(app, host='0.0.0.0', port=5000)