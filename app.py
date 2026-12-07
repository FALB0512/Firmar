import os, sqlite3, secrets, csv, io
from datetime import date, datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, g, Response, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
app=Flask(__name__)
ROOT=os.path.dirname(os.path.abspath(__file__))
DATA=os.path.join(ROOT,'instance'); os.makedirs(DATA,exist_ok=True)
CERT_DIR=os.path.join(DATA,'certificados')
keyfile=os.path.join(DATA,'secret.key')
if not os.path.exists(keyfile):
    with open(keyfile,'w') as f: f.write(secrets.token_hex(32))
with open(keyfile) as f: app.secret_key=f.read().strip()
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',MAX_CONTENT_LENGTH=10*1024*1024)
FIELDS=[('usuario','Usuario'),('cargo','Cargo'),('centro','Centro de trabajo'),('tipo','Tipo de firma'),('cedula','Cédula'),('inicio','Fecha de inicio'),('fin','Fecha final'),('estado','Estado'),('solicitud','No. de solicitud'),('revocacion','Código de revocación'),('plataforma','Plataforma de instalación')]
STATES=['Activa','En proceso','Revocada']; PLATFORMS=['N/A','Sinco/Bitácora']; ROLES=['Auditor','Administrador','Radicador']
def db():
    if 'db' not in g:
        g.db=sqlite3.connect(os.path.join(DATA,'firmas.db')); g.db.row_factory=sqlite3.Row
    return g.db
@app.teardown_appcontext
def close(e):
    if 'db' in g: g.db.close()
def init():
    db().executescript('''CREATE TABLE IF NOT EXISTS usuarios(id INTEGER PRIMARY KEY, login TEXT UNIQUE NOT NULL, password TEXT NOT NULL, rol TEXT NOT NULL, activo INTEGER DEFAULT 1); CREATE TABLE IF NOT EXISTS firmas(id INTEGER PRIMARY KEY, usuario TEXT NOT NULL,cargo TEXT,centro TEXT,tipo TEXT,cedula TEXT,inicio TEXT,fin TEXT,estado TEXT,solicitud TEXT,revocacion TEXT,plataforma TEXT, archivado INTEGER DEFAULT 0); CREATE TABLE IF NOT EXISTS historial(id INTEGER PRIMARY KEY, fecha TEXT, actor TEXT, accion TEXT, detalle TEXT); CREATE TABLE IF NOT EXISTS certificados_archivo(id INTEGER PRIMARY KEY, firma_id INTEGER NOT NULL, anio INTEGER, inicio TEXT, fin TEXT, archivo TEXT NOT NULL, fecha_carga TEXT, actor TEXT);'''); db().commit()
def audit(action, detail):
    db().execute('INSERT INTO historial(fecha,actor,accion,detalle) VALUES(?,?,?,?)',(datetime.now().isoformat(timespec='seconds'),g.user['login'] if g.user else 'Sistema',action,detail)); db().commit()
@app.before_request
def before():
    g.user=db().execute('SELECT * FROM usuarios WHERE id=? AND activo=1',(session.get('uid'),)).fetchone()
    if 'csrf' not in session: session['csrf']=secrets.token_hex(24)
    if request.method=='POST' and not secrets.compare_digest(session['csrf'],request.form.get('csrf','')): abort(400)
def guard(*roles):
    def dec(fn):
        @wraps(fn)
        def wrap(*a,**k):
            if not g.user: return redirect(url_for('login'))
            if roles and g.user['rol'] not in roles: abort(403)
            return fn(*a,**k)
        return wrap
    return dec
@app.route('/setup',methods=['GET','POST'])
def setup():
    if db().execute('SELECT 1 FROM usuarios LIMIT 1').fetchone(): return redirect(url_for('login'))
    if request.method=='POST':
        name=request.form.get('login','').strip(); pw=request.form.get('password','')
        if not name or len(pw)<12: flash('Usuario obligatorio y contraseña de mínimo 12 caracteres.','error')
        else:
            db().execute('INSERT INTO usuarios(login,password,rol) VALUES(?,?,?)',(name,generate_password_hash(pw),'Auditor')); db().commit(); return redirect(url_for('login'))
    return render_template('login.html',setup=True)
@app.route('/login',methods=['GET','POST'])
def login():
    if not db().execute('SELECT 1 FROM usuarios LIMIT 1').fetchone(): return redirect(url_for('setup'))
    if request.method=='POST':
        u=db().execute('SELECT * FROM usuarios WHERE login=? AND activo=1',(request.form.get('login',''),)).fetchone()
        if u and check_password_hash(u['password'],request.form.get('password','')):
            session.clear(); session['uid']=u['id']; g.user=u; audit('Acceso','Inicio de sesión'); return redirect(url_for('home'))
        flash('Credenciales incorrectas.','error')
    return render_template('login.html',setup=False)
@app.post('/logout')
def logout(): session.clear(); return redirect(url_for('login'))
def records():
    result=[]
    for r in db().execute('SELECT f.*, EXISTS(SELECT 1 FROM certificados_archivo c WHERE c.firma_id=f.id) AS tiene_pdf FROM firmas f WHERE archivado=0 ORDER BY fin,id'):
        x=dict(r); x['dias']=(date.fromisoformat(x['fin'])-date.today()).days if x['fin'] else None
        d=x['dias']; x['vigencia']='No aplica' if x['estado']!='Activa' else 'Sin fecha' if d is None else 'Vencida' if d<0 else 'Crítica' if d<=7 else 'Próxima' if d<=30 else 'Por vencer' if d<=60 else 'Vigente'; result.append(x)
    return result
NIVEL_ALERTA=('Vencida','Crítica','Próxima','Por vencer')
def alertas(): return [r for r in records() if r['vigencia'] in NIVEL_ALERTA]
@app.context_processor
def context():
    al=alertas() if g.user else []
    return dict(me=g.user,csrf=session.get('csrf'),fields=FIELDS,states=STATES,platforms=PLATFORMS,roles=ROLES,alertas=al,criticas=sum(r['vigencia'] in ('Vencida','Crítica') for r in al))
@app.route('/')
@guard()
def home():
    rs=records(); stats=[('Vencidas',sum(r['vigencia']=='Vencida' for r in rs)),('Críticas · 7 días',sum(r['vigencia']=='Crítica' for r in rs)),('Próximas · 30 días',sum(r['vigencia']=='Próxima' for r in rs)),('Por vencer · 60 días',sum(r['vigencia']=='Por vencer' for r in rs))]
    return render_template('home.html',stats=stats,total=len(rs),rows=[r for r in rs if r['vigencia'] in NIVEL_ALERTA])
@app.route('/firmas')
@guard()
def firmas():
    q=request.args.get('q','').lower(); estado=request.args.get('estado',''); centro=request.args.get('centro',''); rs=records(); centros=sorted({r['centro'] for r in rs if r['centro']}); rs=[r for r in rs if (not q or any(q in str(r[k]).lower() for k in ('usuario','cedula','solicitud','centro'))) and (not estado or r['estado']==estado) and (not centro or r['centro']==centro)]; return render_template('firmas.html',rows=rs,centros=centros)
@app.route('/firmas/nueva',methods=['GET','POST'])
@app.route('/firmas/<int:id>/editar',methods=['GET','POST'])
@guard()
def edit(id=None):
    if id and g.user['rol']=='Radicador': abort(403)
    r=dict(db().execute('SELECT * FROM firmas WHERE id=? AND archivado=0',(id,)).fetchone() or {}) if id else {}
    if id and not r: abort(404)
    if request.method=='POST':
        old=r.copy(); r={k:request.form.get(k,'').strip() for k,_ in FIELDS}; errors=[]
        if not all(r[k] for k in ('usuario','cargo','centro','tipo','cedula','estado','plataforma')): errors.append('Complete los campos obligatorios.')
        if r['estado'] not in STATES or r['plataforma'] not in PLATFORMS: errors.append('Selección inválida.')
        if g.user['rol']=='Radicador' and r['estado']!='En proceso': errors.append('El radicador solo puede crear solicitudes en proceso.')
        try:
            a=date.fromisoformat(r['inicio']) if r['inicio'] else None; b=date.fromisoformat(r['fin']) if r['fin'] else None
            if a and b and b<a: errors.append('La fecha final no puede ser anterior a la inicial.')
            if r['estado']=='Activa' and not(a and b): errors.append('Una firma activa requiere ambas fechas.')
        except ValueError: errors.append('Fecha inválida.')
        if r['estado']=='Revocada' and not r['revocacion']: errors.append('Ingrese el código de revocación.')
        pdf=request.files.get('pdf'); has_pdf=bool(pdf and pdf.filename)
        if has_pdf and not es_pdf(pdf): errors.append('El certificado debe ser un archivo PDF válido.')
        if not id and not has_pdf: errors.append('Adjunte el certificado en PDF.')
        if errors:
            for e in errors: flash(e,'error')
        else:
            keys=[k for k,_ in FIELDS]; vals=[r[k] for k in keys]; fid=id
            if id: db().execute('UPDATE firmas SET '+','.join(k+'=?' for k in keys)+' WHERE id=?',vals+[id]); detail='Registro '+str(id)+': '+', '.join(k for k in keys if old.get(k)!=r[k])
            else: cur=db().execute('INSERT INTO firmas('+','.join(keys)+') VALUES('+','.join('?' for k in keys)+')',vals); fid=cur.lastrowid; detail='Registro '+str(fid)
            if has_pdf: guardar_version(fid,pdf,r); detail+=' + nueva versión PDF'
            audit('Edición' if id else 'Radicación',detail); flash('Registro guardado.'); return redirect(url_for('firmas'))
    versiones=db().execute('SELECT * FROM certificados_archivo WHERE firma_id=? ORDER BY id DESC',(id,)).fetchall() if id else []
    return render_template('edit.html',r=r,id=id,versiones=versiones)
def es_pdf(f):
    ok=f.filename.lower().endswith('.pdf') and f.stream.read(5)==b'%PDF-'; f.stream.seek(0); return ok
def guardar_version(fid,pdf,r):
    nombre=secrets.token_hex(16)+'.pdf'; os.makedirs(CERT_DIR,exist_ok=True); pdf.save(os.path.join(CERT_DIR,nombre))
    anio=int(r['inicio'][:4]) if r['inicio'] else date.today().year
    db().execute('INSERT INTO certificados_archivo(firma_id,anio,inicio,fin,archivo,fecha_carga,actor) VALUES(?,?,?,?,?,?,?)',(fid,anio,r['inicio'],r['fin'],nombre,datetime.now().isoformat(timespec='seconds'),g.user['login']))
@app.route('/firmas/<int:id>/pdf')
@app.route('/archivos/<int:vid>')
@guard()
def ver_pdf(id=None,vid=None):
    q='SELECT c.archivo,c.anio,f.cedula FROM certificados_archivo c JOIN firmas f ON f.id=c.firma_id WHERE '
    if vid: v=db().execute(q+'c.id=?',(vid,)).fetchone()
    else: v=db().execute(q+'c.firma_id=? ORDER BY c.id DESC LIMIT 1',(id,)).fetchone()
    if not v: abort(404)
    return send_from_directory(CERT_DIR,v['archivo'],mimetype='application/pdf',as_attachment=bool(request.args.get('descargar')),download_name=secure_filename(f"certificado_{v['cedula']}_{v['anio']}.pdf"))
@app.post('/firmas/<int:id>/eliminar')
@guard('Auditor')
def delete(id):
    f=db().execute('SELECT usuario FROM firmas WHERE id=?',(id,)).fetchone()
    if not f: abort(404)
    archivos=[v['archivo'] for v in db().execute('SELECT archivo FROM certificados_archivo WHERE firma_id=?',(id,))]
    db().execute('DELETE FROM certificados_archivo WHERE firma_id=?',(id,)); db().execute('DELETE FROM firmas WHERE id=?',(id,)); db().commit()
    for a in archivos:
        try: os.remove(os.path.join(CERT_DIR,a))
        except FileNotFoundError: pass
    audit('Eliminación de certificado',f"Registro {id}: {f['usuario']}, {len(archivos)} versiones"); flash('Certificado eliminado.')
    return redirect(url_for('firmas'))
@app.post('/firmas/<int:id>/archivar')
@guard('Auditor')
def archive(id): db().execute('UPDATE firmas SET archivado=1 WHERE id=?',(id,)); audit('Archivo',f'Registro {id}'); return redirect(url_for('firmas'))
@app.route('/archivados')
@guard('Auditor')
def archivados():
    rows=db().execute('SELECT f.*, EXISTS(SELECT 1 FROM certificados_archivo c WHERE c.firma_id=f.id) AS tiene_pdf FROM firmas f WHERE archivado=1 ORDER BY f.id DESC').fetchall()
    return render_template('archivados.html',rows=rows)
@app.post('/firmas/<int:id>/restaurar')
@guard('Auditor')
def restore(id):
    if not db().execute('SELECT 1 FROM firmas WHERE id=? AND archivado=1',(id,)).fetchone(): abort(404)
    db().execute('UPDATE firmas SET archivado=0 WHERE id=?',(id,)); audit('Restauración',f'Registro {id}'); flash('Registro restaurado.')
    return redirect(url_for('archivados'))
@app.route('/exportar')
@guard('Auditor','Administrador')
def export():
    s=io.StringIO(); w=csv.writer(s); w.writerow([v for k,v in FIELDS]+['Días restantes','Vigencia'])
    def safe(v):
        if isinstance(v,str) and v.startswith(('=','+','-','@','\t','\r')): return "'"+v
        return v
    for r in records(): w.writerow([safe(r[k]) for k,v in FIELDS]+[r['dias'],r['vigencia']])
    audit('Exportación','Inventario CSV'); return Response('\ufeff'+s.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=firmas.csv'})
@app.route('/usuarios',methods=['GET','POST'])
@guard('Auditor')
def users():
    if request.method=='POST':
        name=request.form.get('login','').strip(); pw=request.form.get('password',''); role=request.form.get('rol','')
        if not name or len(pw)<12 or role not in ROLES: flash('Verifique los datos. Contraseña mínima: 12 caracteres.','error')
        else:
            try: db().execute('INSERT INTO usuarios(login,password,rol) VALUES(?,?,?)',(name,generate_password_hash(pw),role)); audit('Alta de cuenta',name+' / '+role); flash('Cuenta creada.')
            except sqlite3.IntegrityError: flash('El usuario ya existe.','error')
    return render_template('users.html',rows=db().execute('SELECT id,login,rol,activo FROM usuarios ORDER BY login').fetchall())
def otros_auditores(id):
    return db().execute("SELECT COUNT(*) FROM usuarios WHERE rol='Auditor' AND activo=1 AND id!=?",(id,)).fetchone()[0]
@app.post('/usuarios/<int:id>/toggle')
@guard('Auditor')
def toggle(id):
    u=db().execute('SELECT * FROM usuarios WHERE id=?',(id,)).fetchone()
    if not u: abort(404)
    if id==g.user['id']: flash('No puede deshabilitar su propia cuenta.','error')
    elif u['activo'] and u['rol']=='Auditor' and otros_auditores(id)==0: flash('Debe quedar al menos un auditor activo.','error')
    else: db().execute('UPDATE usuarios SET activo=1-activo WHERE id=?',(id,)); db().commit(); audit('Cambio de acceso',f"{u['login']}: {'deshabilitada' if u['activo'] else 'habilitada'}")
    return redirect(url_for('users'))
@app.route('/usuarios/<int:id>/editar',methods=['GET','POST'])
@guard('Auditor')
def user_edit(id):
    u=db().execute('SELECT * FROM usuarios WHERE id=?',(id,)).fetchone()
    if not u: abort(404)
    if request.method=='POST':
        name=request.form.get('login','').strip(); role=request.form.get('rol',''); pw=request.form.get('password','')
        if not name or role not in ROLES or (pw and len(pw)<12): flash('Verifique los datos. Contraseña mínima: 12 caracteres.','error')
        elif id==g.user['id'] and role!=u['rol']: flash('No puede cambiar su propio perfil.','error')
        elif u['rol']=='Auditor' and role!='Auditor' and u['activo'] and otros_auditores(id)==0: flash('Debe quedar al menos un auditor activo.','error')
        else:
            try:
                db().execute('UPDATE usuarios SET login=?,rol=? WHERE id=?',(name,role,id))
                if pw: db().execute('UPDATE usuarios SET password=? WHERE id=?',(generate_password_hash(pw),id))
                db().commit()
                cambios=[n for n,v in (('usuario',name!=u['login']),('perfil',role!=u['rol']),('contraseña',bool(pw))) if v]
                audit('Edición de cuenta',f'Cuenta {id}: '+(', '.join(cambios) or 'sin cambios')); flash('Cuenta actualizada.'); return redirect(url_for('users'))
            except sqlite3.IntegrityError: flash('El usuario ya existe.','error')
    return render_template('user_edit.html',u=u)
@app.post('/usuarios/<int:id>/eliminar')
@guard('Auditor')
def user_delete(id):
    u=db().execute('SELECT * FROM usuarios WHERE id=?',(id,)).fetchone()
    if not u: abort(404)
    if id==g.user['id']: flash('No puede eliminar su propia cuenta.','error')
    elif u['activo'] and u['rol']=='Auditor' and otros_auditores(id)==0: flash('Debe quedar al menos un auditor activo.','error')
    else: db().execute('DELETE FROM usuarios WHERE id=?',(id,)); db().commit(); audit('Eliminación de cuenta',f"{u['login']} / {u['rol']}"); flash('Cuenta eliminada.')
    return redirect(url_for('users'))
@app.route('/cuenta/contrasena',methods=['GET','POST'])
@guard()
def password():
    if request.method=='POST':
        actual=request.form.get('actual',''); nueva=request.form.get('nueva','')
        if not check_password_hash(g.user['password'],actual): flash('La contraseña actual no es correcta.','error')
        elif len(nueva)<12: flash('La nueva contraseña debe tener al menos 12 caracteres.','error')
        elif nueva!=request.form.get('confirmar',''): flash('La confirmación no coincide.','error')
        else:
            db().execute('UPDATE usuarios SET password=? WHERE id=?',(generate_password_hash(nueva),g.user['id'])); db().commit(); audit('Cambio de contraseña','Cuenta propia'); flash('Contraseña actualizada.'); return redirect(url_for('home'))
    return render_template('password.html')
@app.route('/historial')
@guard('Auditor')
def history(): return render_template('history.html',rows=db().execute('SELECT * FROM historial ORDER BY id DESC LIMIT 1000').fetchall())
with app.app_context(): init()
if __name__=='__main__': app.run(host='127.0.0.1',port=5000,debug=False)
