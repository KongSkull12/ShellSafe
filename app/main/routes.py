from flask import render_template, redirect, url_for, flash, jsonify, Response, stream_with_context, request, send_file, abort, current_app
from flask_login import login_required, current_user
from app.main import bp
from functools import wraps
from app.models import Alert, Report
from app.firestore_service import get_firestore_service
from app.alert_helpers import normalize_alerts
from app.ml_service import load_metrics
from app.firmware_build import latest_build, build_file
from app.realtime_db_service import (
    get_history,
    get_live_history,
    get_sms_phones,
    set_sms_phones,
    get_sms_test_status,
    request_sms_test,
    MAX_SMS_PHONES,
    get_calibration_status,
    request_calibration,
)
from app.sensor_view import build_live_payload, payload_fingerprint
from app.threshold_service import (
    SENSOR_ORDER,
    get_default_thresholds,
    get_thresholds,
    set_thresholds,
    thresholds_for_form,
)
from datetime import datetime, timedelta
import csv
import io
import json
import os
import time

def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role != role:
                flash("You don't have permission to access this page.")
                return redirect(url_for('main.index'))

            from app.security_service import get_security_metadata, parse_timestamp, utcnow
            metadata = get_security_metadata(current_user)
            if not metadata.get('is_active', True):
                flash('This account has been deactivated.', 'error')
                return redirect(url_for('auth.login'))
            if not metadata.get('email_verified', False):
                flash('Verify your email address before accessing ShellSafe.', 'warning')
                return redirect(url_for('auth.profile'))
            if metadata.get('temporary_password', False):
                expires = parse_timestamp(metadata.get('temporary_password_expires_at'))
                if expires is None or expires <= utcnow():
                    from app.firestore_service import get_firestore_service
                    get_firestore_service().db.collection('users').document(current_user.id).update({
                        'temporary_password': False,
                        'temporary_password_expires_at': None,
                    })
                    flash('Your temporary password has expired. Use Forgot Password to reset it.', 'error')
                    return redirect(url_for('auth.login'))
                return redirect(url_for('auth.change_password'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def _alerts_home():
    if getattr(current_user, 'role', None) == 'authority':
        return redirect(url_for('main.authority_alerts'))
    return redirect(url_for('main.alerts'))

@bp.route('/')
@bp.route('/index')
def index():
    return render_template('index.html', title='Home')

@bp.route('/features')
def features():
    return render_template('features.html', title='Features')

@bp.route('/about')
def about():
    return render_template('about.html', title='About')

def _overview_alerts(limit: int = 4):
    """Recent alerts for the overview strip; never fail the whole page."""
    try:
        db = get_firestore_service()
        return normalize_alerts(db.get_all_alerts(exclude_deleted=True, limit=limit))
    except Exception:
        return []


@bp.route('/dashboard/admin')
@login_required
@role_required('admin')
def admin_dashboard():
    # Prefer Firebase minute log (works on Vercel); fall back to in-memory.
    history = get_history(60) or get_live_history()[-60:]
    return render_template('admin_dashboard.html', title='Overview',
                         live=build_live_payload(),
                         history=history[-60:],
                         alerts=_overview_alerts())

@bp.route('/dashboard/authority')
@login_required
@role_required('authority')
def authority_dashboard():
    history = get_history(60) or get_live_history()[-60:]
    return render_template('authority_dashboard.html', title='Overview',
                         live=build_live_payload(),
                         history=history[-60:],
                         alerts=_overview_alerts())

@bp.route('/dashboard/authority/alerts')
@login_required
@role_required('authority')
def authority_alerts():
    db = get_firestore_service()
    alerts = normalize_alerts(db.get_risk_alerts())
    return render_template('authority_alerts.html', title='Authority Alerts', alerts=alerts)

@bp.route('/alerts')
@login_required
def alerts():
    try:
        db = get_firestore_service()
        all_alerts = normalize_alerts(db.get_all_alerts(exclude_deleted=True))
    except Exception:
        all_alerts = []
        flash('Alerts could not be loaded right now. Try again in a minute.', 'warning')
    return render_template('alerts.html', title='Alerts', alerts=all_alerts)

@bp.route('/alerts/mark_all_read', methods=['POST'])
@login_required
def mark_all_read():
    db = get_firestore_service()
    count = db.mark_all_alerts_read()
    if count:
        flash(f'Marked {count} alert(s) as read.', 'success')
    else:
        flash('No unread alerts to mark.', 'info')
    return _alerts_home()

@bp.route('/alerts/clear_old', methods=['POST'])
@login_required
def clear_old():
    """Delete all acknowledged alerts (soft delete)."""
    db = get_firestore_service()
    count = db.clear_acknowledged_alerts()
    if count:
        flash(f'Cleared {count} read alert(s).', 'success')
    else:
        flash('No read alerts to clear. Mark alerts as read first.', 'info')
    return _alerts_home()

@bp.route('/alerts/mark_read/<alert_id>', methods=['POST'])
@login_required
def mark_read(alert_id):
    db = get_firestore_service()
    
    # Check if alert exists
    alert_doc = db.db.collection('alerts').document(alert_id).get()
    if not alert_doc.exists:
        flash('Alert not found.', 'error')
        return _alerts_home()
    
    db.update_alert(alert_id, {'is_acknowledged': True})
    flash('Alert marked as read.', 'success')
    return _alerts_home()

@bp.route('/alerts/delete/<alert_id>', methods=['POST'])
@login_required
def delete_alert(alert_id):
    db = get_firestore_service()
    
    # Check if alert exists
    alert_doc = db.db.collection('alerts').document(alert_id).get()
    if not alert_doc.exists:
        flash('Alert not found.', 'error')
        return _alerts_home()
    
    db.delete_alert(alert_id, permanent=False)
    flash('Alert moved to Recently Deleted.', 'success')
    return _alerts_home()

@bp.route('/recently_deleted')
@login_required
def recently_deleted():
    db = get_firestore_service()
    deleted_alerts = normalize_alerts(db.get_deleted_alerts())
    return render_template('recently_deleted.html', title='Recently Deleted', alerts=deleted_alerts)

@bp.route('/recently_deleted/restore/<alert_id>', methods=['POST'])
@login_required
def restore_alert(alert_id):
    db = get_firestore_service()
    
    # Check if alert exists
    alert_doc = db.db.collection('alerts').document(alert_id).get()
    if not alert_doc.exists:
        flash('Alert not found.', 'error')
        return redirect(url_for('main.recently_deleted'))
    
    db.restore_alert(alert_id)
    flash('Alert restored.', 'success')
    return redirect(url_for('main.recently_deleted'))

@bp.route('/recently_deleted/delete_permanently/<alert_id>', methods=['POST'])
@login_required
def delete_permanently(alert_id):
    db = get_firestore_service()
    
    # Check if alert exists
    alert_doc = db.db.collection('alerts').document(alert_id).get()
    if not alert_doc.exists:
        flash('Alert not found.', 'error')
        return redirect(url_for('main.recently_deleted'))
    
    db.delete_alert(alert_id, permanent=True)
    flash('Alert permanently deleted.', 'success')
    return redirect(url_for('main.recently_deleted'))

@bp.route('/data_history')
@login_required
def data_history():
    return render_template('data_history.html', title='Data history',
                           live=build_live_payload(),
                           history=get_history(1440))


@bp.route('/model')
@login_required
@role_required('admin')
def ml_model():
    return render_template('ml_model.html', title='Prediction model', metrics=load_metrics())

@bp.route('/devices')
@login_required
def devices():
    live = build_live_payload()
    return render_template(
        'devices.html',
        title='Devices',
        live=live,
        sensor_data=live['sensor_data'],
    )


@bp.route('/settings/sms', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def sms_settings():
    """Admin Notification Settings — up to 4 SMS recipients for T-Call A7670."""
    phones = get_sms_phones()

    if request.method == 'POST':
        submitted = []
        for i in range(1, MAX_SMS_PHONES + 1):
            value = (request.form.get(f'phone_{i}') or '').strip()
            if value:
                submitted.append(value)

        if len(submitted) > MAX_SMS_PHONES:
            flash(f'You can save at most {MAX_SMS_PHONES} phone numbers.', 'error')
            return redirect(url_for('main.sms_settings'))

        try:
            saved = set_sms_phones(submitted)
        except Exception as exc:
            flash(f'Failed to save SMS numbers: {exc}', 'error')
            return redirect(url_for('main.sms_settings'))

        if submitted and not saved:
            flash('No valid phone numbers. Use E.164 format, e.g. +639171234567.', 'error')
        elif len(saved) < len(submitted):
            flash(
                f'Saved {len(saved)} valid number(s). Invalid entries were skipped.',
                'warning',
            )
        else:
            flash(f'SMS recipients updated ({len(saved)} of {MAX_SMS_PHONES} max).', 'success')
        return redirect(url_for('main.sms_settings'))

    # Pad to MAX_SMS_PHONES slots for the form
    phone_slots = list(phones) + [''] * (MAX_SMS_PHONES - len(phones))
    return render_template(
        'sms_settings.html',
        title='SMS Notification Settings',
        phone_slots=phone_slots[:MAX_SMS_PHONES],
        max_phones=MAX_SMS_PHONES,
        saved_count=len(phones),
        sms_test=get_sms_test_status(),
    )


@bp.route('/settings/sms/test', methods=['POST'])
@login_required
@role_required('admin')
def sms_test_send():
    """Queue a manual SMS test for the on-device A7670 modem."""
    wants_json = (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or request.accept_mimetypes.best == 'application/json'
        or 'application/json' in (request.headers.get('Accept') or '')
    )
    try:
        payload = request_sms_test(
            requested_by=getattr(current_user, 'email', None) or 'admin'
        )
    except ValueError as exc:
        if wants_json:
            return jsonify({'ok': False, 'error': str(exc)}), 400
        flash(str(exc), 'error')
        return redirect(url_for('main.sms_settings'))
    except Exception as exc:
        if wants_json:
            return jsonify({'ok': False, 'error': f'Failed to queue test SMS: {exc}'}), 500
        flash(f'Failed to queue test SMS: {exc}', 'error')
        return redirect(url_for('main.sms_settings'))

    if wants_json:
        return jsonify({'ok': True, 'sms_test': payload})
    flash(
        'Test SMS queued. Keep the device online — the modem will send it shortly.',
        'success',
    )
    return redirect(url_for('main.sms_settings'))


@bp.route('/settings/sms/test/status')
@login_required
@role_required('admin')
def sms_test_status():
    """Poll SMS test delivery status written by firmware."""
    return jsonify({'ok': True, 'sms_test': get_sms_test_status()})


@bp.route('/settings/calibration')
@login_required
@role_required('admin')
def calibration_settings():
    """Admin page that runs probe calibration steps on the device."""
    live = build_live_payload()
    return render_template(
        'calibration.html',
        title='Calibration',
        live=live,
        sensor_data=live['sensor_data'] or {},
        calibration=get_calibration_status(),
    )


@bp.route('/settings/calibration/run', methods=['POST'])
@login_required
@role_required('admin')
def calibration_run():
    """Queue one calibration step for the device."""
    body = request.get_json(silent=True) or request.form
    try:
        status = request_calibration(
            body.get('step'),
            body.get('value'),
            requested_by=getattr(current_user, 'email', None) or 'admin',
        )
    except ValueError as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 400
    except Exception as exc:
        return jsonify({'ok': False, 'error': f'Could not reach Firebase: {exc}'}), 500
    return jsonify({'ok': True, 'calibration': status})


@bp.route('/settings/calibration/status')
@login_required
@role_required('admin')
def calibration_status():
    return jsonify({'ok': True, 'calibration': get_calibration_status()})


@bp.route('/settings/firmware')
@login_required
@role_required('admin')
def firmware_settings():
    """Flash the ESP32 over USB from the browser (Web Serial)."""
    return render_template('firmware.html', title='Firmware', build=latest_build())


@bp.route('/settings/firmware/<kind>.bin')
@login_required
@role_required('admin')
def firmware_download(kind):
    path = build_file(kind)
    if path is None:
        abort(404)
    return send_file(path, mimetype='application/octet-stream', max_age=0)


@bp.route('/settings/thresholds', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def threshold_settings():
    """Admin page to set each sensor's normal range and alert limits."""
    if request.method == 'POST':
        submitted = {}
        for key in SENSOR_ORDER:
            submitted[key] = {
                'normal_min': request.form.get(f'{key}_normal_min'),
                'normal_max': request.form.get(f'{key}_normal_max'),
                'alert_min': request.form.get(f'{key}_alert_min'),
                'alert_max': request.form.get(f'{key}_alert_max'),
            }
        try:
            set_thresholds(submitted)
            flash('Sensor thresholds saved. Risk scoring and in-app alerts will use these values.', 'success')
        except Exception as exc:
            flash(f'Failed to save thresholds: {exc}', 'error')
        return redirect(url_for('main.threshold_settings'))

    return render_template(
        'threshold_settings.html',
        title='Alert Thresholds',
        sensors=thresholds_for_form(),
        defaults=get_default_thresholds(),
    )


@bp.route('/admin/accounts', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def admin_accounts():
    from app.auth.forms import CreateAuthorityForm
    from app.security_service import generate_temporary_password, validate_password, secure_token, token_digest, utcnow, log_activity
    from app.email_service import send_email

    form = CreateAuthorityForm()
    db = get_firestore_service()

    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if db.get_user_by_email(email):
            flash('An account already exists with that email.', 'error')
            return redirect(url_for('main.admin_accounts'))

        temporary_password = generate_temporary_password()
        password_error = validate_password(temporary_password)
        if password_error:
            flash(password_error, 'error')
            return redirect(url_for('main.admin_accounts'))

        from werkzeug.security import generate_password_hash
        expires = utcnow() + timedelta(hours=int(os.environ.get('TEMP_PASSWORD_HOURS', '24')))
        ref = db.db.collection('users').document()
        ref.set({
            'email_id': email,
            'password': generate_password_hash(temporary_password),
            'role': 'authority',
            'email_verified': False,
            'temporary_password': True,
            'temporary_password_expires_at': expires,
            'is_active': True,
            'created_at': utcnow(),
            'updated_at': utcnow(),
        })

        verification_token = secure_token()
        db.db.collection('security_tokens').document(token_digest(verification_token)).set({
            'user_id': ref.id,
            'kind': 'verify',
            'expires_at': utcnow() + timedelta(hours=int(os.environ.get('EMAIL_VERIFICATION_HOURS', '24'))),
            'used': False,
            'created_at': utcnow(),
        })
        verification_link = url_for('auth.verify_email', token=verification_token, _external=True)
        try:
            send_email(
                email,
                'Your ShellSafe account',
                f'An administrator created your account. Sign in with this temporary password: {temporary_password}\n\nVerify: {verification_link}\nThe temporary password expires in {os.environ.get("TEMP_PASSWORD_HOURS", "24")} hours.',
                f'<p>An administrator created your ShellSafe account.</p><p>Temporary password: <strong>{temporary_password}</strong></p><p><a href="{verification_link}">Verify email</a></p>',
            )
        except Exception as exc:
            current_app.logger.warning('Account delivery email failed: %s', exc)

        log_activity('Account created', 'Authority account provisioned', 'Account', 'Success', user=current_user, record_id=ref.id)
        flash('Authority account created. A verification email and temporary password were delivered securely.', 'success')
        return redirect(url_for('main.admin_accounts'))

    users = []
    for doc in db.db.collection('users').order_by('created_at', direction='DESCENDING').stream():
        data = doc.to_dict()
        users.append({'id': doc.id, **data})
    return render_template('admin_accounts.html', title='User accounts', form=form, users=users)


@bp.route('/admin/accounts/<user_id>/<action>', methods=['POST'])
@login_required
@role_required('admin')
def admin_account_action(user_id, action):
    from app.security_service import log_activity, utcnow, generate_temporary_password, secure_token, token_digest
    from app.email_service import send_email

    db = get_firestore_service()
    ref = db.db.collection('users').document(user_id)
    doc = ref.get()
    if not doc.exists:
        flash('Account not found.', 'error')
        return redirect(url_for('main.admin_accounts'))

    data = doc.to_dict()
    if action == 'deactivate':
        ref.update({'is_active': False, 'updated_at': utcnow()})
        log_activity('Account deactivated', 'Authority account deactivated', 'Account', 'Success', user=current_user, record_id=user_id)
        flash('Account deactivated.', 'success')
    elif action == 'reactivate':
        ref.update({'is_active': True, 'updated_at': utcnow()})
        log_activity('Account reactivated', 'Authority account reactivated', 'Account', 'Success', user=current_user, record_id=user_id)
        flash('Account reactivated.', 'success')
    elif action == 'reset-temporary':
        from werkzeug.security import generate_password_hash
        temporary_password = generate_temporary_password()
        expires = utcnow() + timedelta(hours=int(os.environ.get('TEMP_PASSWORD_HOURS', '24')))
        ref.update({
            'password': generate_password_hash(temporary_password),
            'temporary_password': True,
            'temporary_password_expires_at': expires,
            'updated_at': utcnow(),
        })
        token = secure_token()
        db.db.collection('security_tokens').document(token_digest(token)).set({
            'user_id': user_id,
            'kind': 'verify',
            'expires_at': utcnow() + timedelta(hours=int(os.environ.get('EMAIL_VERIFICATION_HOURS', '24'))),
            'used': False,
            'created_at': utcnow(),
        })
        try:
            send_email(
                data.get('email_id'),
                'Your ShellSafe temporary password',
                f'An administrator reset your password. Temporary password: {temporary_password}\nThis password expires in {os.environ.get("TEMP_PASSWORD_HOURS", "24")} hours.',
            )
        except Exception as exc:
            current_app.logger.warning('Temporary password email failed: %s', exc)
        log_activity('Password reset by administrator', 'Temporary password issued', 'Account', 'Success', user=current_user, record_id=user_id)
        flash('Temporary password reset and delivered by email.', 'success')
    else:
        flash('Unknown account action.', 'error')
    return redirect(url_for('main.admin_accounts'))


@bp.route('/admin/activity-logs')
@login_required
@role_required('admin')
def activity_logs():
    from app.security_service import parse_timestamp
    db = get_firestore_service()
    search = (request.args.get('q') or '').strip().lower()
    role = (request.args.get('role') or '').strip().lower()
    action = (request.args.get('action') or '').strip().lower()
    user_filter = (request.args.get('user') or '').strip().lower()
    date_start = (request.args.get('date_start') or '').strip()
    date_end = (request.args.get('date_end') or '').strip()
    export = request.args.get('export') == '1'

    docs = list(db.db.collection('activity_logs').order_by('timestamp', direction='DESCENDING').limit(1000).stream())
    records = []
    for doc in docs:
        item = {'id': doc.id, **doc.to_dict()}
        haystack = ' '.join(str(item.get(key, '')) for key in ('user_name', 'user_role', 'action', 'description', 'module', 'status')).lower()
        if search and search not in haystack:
            continue
        if role and str(item.get('user_role', '')).lower() != role:
            continue
        if action and action not in str(item.get('action', '')).lower():
            continue
        if user_filter and user_filter not in str(item.get('user_name', '')).lower():
            continue
        if date_start or date_end:
            timestamp = parse_timestamp(item.get('timestamp'))
            if date_start:
                try:
                    if timestamp < datetime.fromisoformat(date_start):
                        continue
                except ValueError:
                    pass
            if date_end:
                try:
                    if timestamp >= datetime.fromisoformat(date_end) + timedelta(days=1):
                        continue
                except ValueError:
                    pass
        records.append(item)

    if export:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Log ID', 'User ID', 'User Name', 'Role', 'Action', 'Description', 'Module', 'Record ID', 'Status', 'Timestamp'])
        for item in records:
            writer.writerow([item.get('id'), item.get('user_id'), item.get('user_name'), item.get('user_role'), item.get('action'), item.get('description'), item.get('module'), item.get('record_id'), item.get('status'), item.get('timestamp')])
        response = Response(output.getvalue(), mimetype='text/csv')
        response.headers['Content-Disposition'] = 'attachment; filename=shellsafe-audit-log.csv'
        log_activity('Activity logs exported', 'Admin exported filtered audit records', 'Audit', 'Success', user=current_user)
        return response

    page = max(1, int(request.args.get('page', 1)))
    per_page = 25
    total = len(records)
    records = records[(page - 1) * per_page:page * per_page]
    return render_template('activity_logs.html', title='Activity logs', records=records,
                           search=search, role_filter=role, action_filter=action,
                           user_filter=user_filter, date_start=date_start, date_end=date_end,
                           page=page, per_page=per_page, total=total)

@bp.route('/api/sensor-data')
@login_required
def api_sensor_data():
    return jsonify(build_live_payload())


@bp.route('/api/sensor-stream')
@login_required
def api_sensor_stream():
    """Push sensor updates when Firebase data changes (throttled).

    Disabled on Vercel: serverless functions cannot hold SSE open, and the
    infinite loop was exhausting the Function until the 300s timeout (500s).
    Clients fall back to /api/sensor-data polling via live.js.
    """
    if os.environ.get('VERCEL') == '1':
        return Response(status=204)

    @stream_with_context
    def generate():
        last_key = object()
        keepalive_counter = 0

        while True:
            # Alerts are raised by the background sampler, not per client.
            payload = build_live_payload()
            key = payload_fingerprint(payload)
            if key != last_key:
                last_key = key
                yield f"data: {json.dumps(payload)}\n\n"
                keepalive_counter = 0
            else:
                keepalive_counter += 1
                if keepalive_counter >= 10:
                    yield ": keepalive\n\n"
                    keepalive_counter = 0

            time.sleep(3)

    return Response(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        },
    )

@bp.route('/reports')
@login_required
def reports():
    db = get_firestore_service()
    all_reports = db.get_all_reports(status='active')
    return render_template('reports.html', title='Monitoring Reports', reports=all_reports)

@bp.route('/reports/deleted')
@login_required
def deleted_reports_view():
    db = get_firestore_service()
    deleted = db.get_all_reports(status='deleted')
    return render_template('deleted_reports.html', title='Deleted Reports', reports=deleted)

@bp.route('/reports/delete/<report_id>', methods=['POST'])
@login_required
def delete_report(report_id):
    db = get_firestore_service()
    
    # Check if report exists
    report_doc = db.db.collection('reports').document(report_id).get()
    if not report_doc.exists:
        flash('Report not found.', 'error')
        return redirect(url_for('main.reports'))
    
    db.delete_report(report_id, permanent=False, deleted_by='System Admin')
    flash('Report moved to deleted reports.', 'success')
    return redirect(url_for('main.reports'))

@bp.route('/reports/restore/<report_id>', methods=['POST'])
@login_required
def restore_report(report_id):
    db = get_firestore_service()
    
    # Check if report exists
    report_doc = db.db.collection('reports').document(report_id).get()
    if not report_doc.exists:
        flash('Report not found.', 'error')
        return redirect(url_for('main.deleted_reports_view'))
    
    db.restore_report(report_id)
    flash('Report restored.', 'success')
    return redirect(url_for('main.deleted_reports_view'))

@bp.route('/reports/permanent_delete/<report_id>', methods=['POST'])
@login_required
def delete_report_permanently(report_id):
    db = get_firestore_service()
    
    # Check if report exists
    report_doc = db.db.collection('reports').document(report_id).get()
    if not report_doc.exists:
        flash('Report not found.', 'error')
        return redirect(url_for('main.deleted_reports_view'))
    
    db.delete_report(report_id, permanent=True)
    flash('Report permanently deleted.', 'success')
    return redirect(url_for('main.deleted_reports_view'))
