from flask import Flask, render_template, jsonify, request, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, UserMixin
import re, datetime

app = Flask(__name__)
app.secret_key = "netsecure123"
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True)
    password = db.Column(db.String(100))

class LogEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(50))
    method = db.Column(db.String(10))
    path = db.Column(db.String(200))
    status = db.Column(db.Integer)
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username']).first()
        if user and user.password == request.form['password']:
            login_user(user)
            return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/logs')
@login_required
def logs():
    entries = LogEntry.query.order_by(LogEntry.timestamp.desc()).limit(100).all()
    return render_template('logs.html', logs=entries)

@app.route('/api/parse-logs')
@login_required
def parse_logs():
    results = []
    pattern = r'(\S+) .+ \[(.+)\] "(\S+) (\S+) \S+" (\d+)'
    try:
        with open('logs/access.log') as f:
            for line in f:
                m = re.match(pattern, line)
                if m:
                    ip, time, method, path, status = m.groups()
                    entry = LogEntry(ip=ip, method=method, path=path, status=int(status))
                    db.session.add(entry)
                    results.append({'ip': ip, 'method': method, 'path': path, 'status': status})
        db.session.commit()
    except FileNotFoundError:
        return jsonify({'error': 'access.log not found'}), 404
    return jsonify(results)

@app.route('/api/stats')
@login_required
def stats():
    total = LogEntry.query.count()
    errors = LogEntry.query.filter(LogEntry.status >= 400).count()
    top_ips = db.session.query(LogEntry.ip, db.func.count(LogEntry.ip).label('count'))\
              .group_by(LogEntry.ip).order_by(db.text('count DESC')).limit(5).all()
    return jsonify({
        'total_requests': total,
        'error_count': errors,
        'top_ips': [{'ip': ip, 'count': c} for ip, c in top_ips]
    })
@app.route('/security')
@login_required
def security():
    return render_template('security.html')

@app.route('/admin')
@login_required
def admin():
    return render_template('admin.html')

@app.route('/api/security')
@login_required
def security_api():
    from sqlalchemy import func
    ip_stats = db.session.query(
        LogEntry.ip,
        func.count(LogEntry.ip).label('total'),
        func.sum(db.case((LogEntry.status >= 400, 1), else_=0)).label('errors')
    ).group_by(LogEntry.ip).all()
    suspicious = [{'ip': s.ip, 'total': s.total, 'errors': int(s.errors or 0)}
                  for s in ip_stats if (s.errors or 0) >= 2]
    total_404 = LogEntry.query.filter(LogEntry.status == 404).count()
    safe_count = len([s for s in ip_stats if (s.errors or 0) < 2])
    return jsonify({'suspicious': suspicious, 'total_404': total_404, 'safe_count': safe_count})

@app.route('/api/add-user', methods=['POST'])
@login_required
def add_user():
    data = request.get_json()
    if User.query.filter_by(username=data['username']).first():
        return jsonify({'success': False, 'error': 'User already exists'})
    db.session.add(User(username=data['username'], password=data['password']))
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/users')
@login_required
def get_users():
    users = User.query.all()
    return jsonify([{'id': u.id, 'username': u.username} for u in users])

@app.route('/api/clear-logs', methods=['POST'])
@login_required
def clear_logs():
    LogEntry.query.delete()
    db.session.commit()
    return jsonify({'message': 'Sab logs clear ho gaye!'})
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username='admin').first():
            db.session.add(User(username='admin', password='admin123'))
            db.session.commit()
    app.run(debug=True, host='0.0.0.0', port=5000)