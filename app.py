from flask import Flask, render_template, redirect, url_for, request, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, UserMixin, current_user
from flask_mail import Mail, Message
from datetime import datetime, timedelta
from apscheduler.schedulers.background import BackgroundScheduler
from werkzeug.security import generate_password_hash, check_password_hash
from scanner import scan_host
import re

# -----------------------------------
# App Configuration
# -----------------------------------
app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///tls_monitor.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Gmail SMTP Setup (update with your real credentials / app password)
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USE_SSL'] = False
app.config['MAIL_USERNAME'] = 'mustaphaabubakar581@gmail.com'
app.config['MAIL_PASSWORD'] = 'cqwbllytgptllzlt'  # <-- replace with your Google App Password
app.config['MAIL_DEFAULT_SENDER'] = ('TLS Monitor', 'mustaphaabubakar581@gmail.com')

db = SQLAlchemy(app)
mail = Mail(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# -----------------------------------
# Database Models
# -----------------------------------
class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    domains = db.relationship('Domain', backref='owner', lazy=True)

class Domain(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    expiry_date = db.Column(db.String(50))
    days_left = db.Column(db.Integer)
    status = db.Column(db.String(50))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

# -----------------------------------
# Login Manager
# -----------------------------------
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# -----------------------------------
# Routes
# -----------------------------------
@app.route('/')
def home():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip().lower()
        password = generate_password_hash(request.form['password'])
        if User.query.filter_by(email=email).first():
            flash('❌ Email already exists. Try logging in.', 'danger')
            return redirect(url_for('login'))
        new_user = User(username=username, email=email, password=password)
        db.session.add(new_user)
        db.session.commit()
        flash('✅ Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash('❌ Invalid email or password', 'danger')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    global next_scan_time
    domains = Domain.query.filter_by(user_id=current_user.id).all()
    next_scan_display = next_scan_time.strftime("%Y-%m-%d %H:%M:%S") if next_scan_time else "Not Scheduled"
    return render_template('dashboard.html', domains=domains, current_year=datetime.now().year, next_scan_display=next_scan_display)

@app.route('/add_domain', methods=['POST'])
@login_required
def add_domain():
    domain_name = request.form.get('domain', '').strip().lower()
    domain_name = re.sub(r'^https?://', '', domain_name).rstrip('/')

    # remove leading www.
    if domain_name.startswith('www.'):
        domain_name = domain_name[4:]

    # Validate domain simple regex
    if not re.match(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$", domain_name):
        flash('❌ Please enter a valid domain name (e.g. example.com).', 'danger')
        return redirect(url_for('dashboard'))

    # Duplication check
    if Domain.query.filter_by(name=domain_name, user_id=current_user.id).first():
        flash('⚠️ Domain already exists in your list.', 'warning')
        return redirect(url_for('dashboard'))

    new_domain = Domain(name=domain_name, user_id=current_user.id, status='PENDING')
    db.session.add(new_domain)
    db.session.commit()

    # Immediately scan the newly added domain and update record
    try:
        res = scan_host(domain_name)
        if res.get('not_after'):
            new_domain.expiry_date = res['not_after'].strftime("%Y-%m-%d")
        new_domain.days_left = res.get('days_to_expiry')
        new_domain.status = res.get('status', 'UNKNOWN')
        db.session.commit()
    except Exception as e:
        print(f"[add_domain] scan failed for {domain_name}: {e}")

    flash('✅ Domain added and scanned successfully!', 'success')
    return redirect(url_for('dashboard'))

@app.route('/remove_domain/<int:domain_id>', methods=['POST'])
@login_required
def remove_domain(domain_id):
    domain = Domain.query.filter_by(id=domain_id, user_id=current_user.id).first()
    if not domain:
        flash('❌ Domain not found or unauthorized action.', 'danger')
        return redirect(url_for('dashboard'))
    db.session.delete(domain)
    db.session.commit()
    flash(f"✅ Domain '{domain.name}' removed successfully.", 'success')
    return redirect(url_for('dashboard'))

@app.route('/send-test-email')
@login_required
def send_test_email():
    msg = Message(
        subject='TLS/SSL Monitoring System – Test Email',
        recipients=[current_user.email],
        body=f"Hello {current_user.username},\n\nThis is a test alert from your TLS/SSL Monitoring System.\n\nIf you received this message, your email alert feature is working correctly.\n\nRegards,\nTLS Monitor Team"
    )
    try:
        mail.send(msg)
        flash('✅ Test email sent successfully! Check your inbox.', 'success')
    except Exception as e:
        flash(f'❌ Failed to send email: {str(e)}', 'danger')
    return redirect(url_for('dashboard'))

@app.route('/scan-all')
@login_required
def scan_all_domains():
    """Manually triggered scan for the logged-in user's domains."""
    domains = Domain.query.filter_by(user_id=current_user.id).all()
    scanned_count = 0

    for domain in domains:
        try:
            result = scan_host(domain.name)
            print(f"[DEBUG] Scan result for {domain.name}: {result}")

            # Default values
            domain.expiry_date = None
            domain.days_left = None

            # Update fields based on scan result
            if result.get("status") == "VALID":
                domain.status = "VALID"
                if "not_after" in result:
                    domain.expiry_date = result["not_after"].strftime("%Y-%m-%d")
                if "days_to_expiry" in result:
                    domain.days_left = result["days_to_expiry"]

            elif result.get("status") in ["EXPIRED", "EXPIRING", "EXPIRING_SOON"]:
                domain.status = result["status"]
                if "not_after" in result:
                    domain.expiry_date = result["not_after"].strftime("%Y-%m-%d")
                if "days_to_expiry" in result:
                    domain.days_left = result["days_to_expiry"]

            elif result.get("status") in ["MISCONFIGURED", "UNREACHABLE"]:
                domain.status = result["status"]
                domain.expiry_date = None
                domain.days_left = None

            else:
                domain.status = "UNKNOWN"

            db.session.commit()
            scanned_count += 1

            # Send alerts for misconfigured or expiring domains
            if domain.status in ["EXPIRED", "MISCONFIGURED", "UNREACHABLE"] or \
               (domain.days_left is not None and domain.days_left <= 15):
                msg = Message(
                    subject=f"⚠️ SSL Alert: {domain.name} - {domain.status}",
                    recipients=[current_user.email],
                    body=(
                        f"Dear {current_user.username},\n\n"
                        f"The SSL/TLS certificate for '{domain.name}' is currently *{domain.status}*.\n"
                        f"Expiry Date: {domain.expiry_date or 'N/A'}\n"
                        f"Days Left: {domain.days_left or 'Unknown'}\n\n"
                        f"Please review this domain as soon as possible.\n\n"
                        f"Regards,\nTLS/SSL Monitoring System"
                    )
                )
                try:
                    mail.send(msg)
                    print(f"[ALERT] Email sent to {current_user.email} for {domain.name}")
                except Exception as e:
                    print(f"[ERROR] Failed to send alert for {domain.name}: {e}")

        except Exception as e:
            print(f"[ERROR] Failed to scan {domain.name}: {e}")
            continue

    flash(f'✅ Scanned {scanned_count} domains and sent alerts where needed.', 'success')
    return redirect(url_for('dashboard'))


# ------------------------
# AUTO SCAN (background)
# ------------------------
def auto_scan_all_domains():
    """Background scan that runs every 24 hours and sends alerts."""
    global next_scan_time
    with app.app_context():
        users = User.query.all()
        for user in users:
            domains = Domain.query.filter_by(user_id=user.id).all()
            for domain in domains:
                try:
                    result = scan_host(domain.name)
                    print(f"[AUTO SCAN DEBUG] {domain.name}: {result}")

                    domain.expiry_date = None
                    domain.days_left = None

                    if result.get("status") == "VALID":
                        domain.status = "VALID"
                        if "not_after" in result:
                            domain.expiry_date = result["not_after"].strftime("%Y-%m-%d")
                        if "days_to_expiry" in result:
                            domain.days_left = result["days_to_expiry"]
                    elif result.get("status") in ["MISCONFIGURED", "UNREACHABLE"]:
                        domain.status = result["status"]
                    else:
                        domain.status = "UNKNOWN"

                    db.session.commit()

                    # Send alerts for bad or soon-expiring certs
                    if domain.status in ["EXPIRED", "MISCONFIGURED", "UNREACHABLE"] or \
                       (domain.days_left is not None and domain.days_left <= 15):
                        msg = Message(
                            subject=f"⚠️ SSL Alert: {domain.name} - {domain.status}",
                            recipients=[user.email],
                            body=(
                                f"Dear {user.username},\n\n"
                                f"The SSL/TLS certificate for '{domain.name}' is currently *{domain.status}*.\n"
                                f"Expiry Date: {domain.expiry_date or 'N/A'}\n"
                                f"Days Left: {domain.days_left or 'Unknown'}\n\n"
                                f"Please review this domain as soon as possible.\n\n"
                                f"Regards,\nTLS/SSL Monitoring System"
                            )
                        )
                        try:
                            mail.send(msg)
                            print(f"[AUTO ALERT] Email sent to {user.email} for {domain.name}")
                        except Exception as e:
                            print(f"[AUTO ALERT ERROR] Could not send email for {domain.name}: {e}")

                except Exception as e:
                    print(f"[AUTO SCAN ERROR] {domain.name}: {e}")
                    continue


        # schedule next run time displayed in UI
        next_scan_time = datetime.now() + timedelta(hours=24)

# Start scheduler
scheduler = BackgroundScheduler()
scheduler.add_job(func=auto_scan_all_domains, trigger='interval', hours=24)
scheduler.start()
next_scan_time = datetime.now() + timedelta(hours=24)

# -----------------------------------
# Run App
# -----------------------------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, use_reloader=False)
