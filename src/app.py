from flask import Flask, render_template, request, redirect, url_for, flash, session
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'dev-secret-key'

# ==== CONFIG MYSQL ====
MYSQL_HOST = 'localhost'
MYSQL_USER = 'root'
MYSQL_PASSWORD = 'luis'
MYSQL_DATABASE = 'daw_auth'

def get_conn():

    return mysql.connector.connect(
        host=MYSQL_HOST,
        user=MYSQL_USER,
        password=MYSQL_PASSWORD,
        database=MYSQL_DATABASE
    )

@app.route('/')
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

# ==== REGISTER ====
@app.route('/register')
def register_form():
    return render_template('register.html', title='Register')

@app.route('/register', methods=['POST'])
def register_submit():
    name = request.form.get('nombre', '').strip()
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    # Validar los datos antes de meterlos en la BD
    if not name or not email or not password:
        flash('Todos los campos son obligatorios.', 'danger')
        return redirect(url_for('register_form'))
    
    if len(password) < 6:

        flash('La contraseña ha de contener 6 caracteres mínimo.', 'danger')
        return redirect(url_for('register_form'))
    
    conn = get_conn()

    try:
        cur = conn.cursor(dictionary=True)

        # 1)Comprobamos que el email existe
        cur.execute('SELECT id FROM users WHERE email=%s', (email,))
        existing = cur.fetchone()
        if existing:
            flash('Ese email ya está registrado.', 'danger')
            return redirect(url_for('register_form'))
        
        # 2) Hash de contraseñas
        password_hash = generate_password_hash(password)

        # 3) Insertar enla base de datos el usuario
        cur.execute('INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s)', (name, email, password_hash))

        conn.commit()
        flash('Registro OK. Ahora inicia sesion.', 'success')
        return redirect(url_for('login'))

    finally:
        conn.close()



# ==== LOGIN ====
@app.route('/login')
def login():
    return render_template('login.html', title='Login')

@app.route('/login', methods=['POST'])
def login_submit():
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    if not email or not password:
        flash('Email y contraseñas obligatorios.', 'danger')
        return redirect(url_for('login'))
    
    conn = get_conn()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute('SELECT * FROM users WHERE email=%s', (email,))

        user = cur.fetchone()

        if not user:
            flash('Usuario incorrecto.', 'danger')
            return redirect(url_for('login'))
        
        if not check_password_hash(user['password_hash'], password):
            flash('Credenciales incorrectas.', 'danger')
            return redirect(url_for('login'))
        
        # SESSION = Diccionario
        session['user_id'] = user['id']
        session['user_name'] = user['name']

        flash('Bienvenido/a, {}!'.format(user['name']), 'success')
        return redirect(url_for('dashboard'))        

    finally:
        conn.close()


# ==== DASHBOARD ====
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Debes iniciar sesion.', 'warning')
        return redirect(url_for('login'))
    
    return render_template('dashboard.html', title='Dashboard', name=session.get('user_name', ''))

# ==== LOGOUT ====
@app.route('/logout')
def logout():
    session.clear()
    flash('Sesión cerrada', 'info')
    return redirect(url_for('login'))












if __name__ == '__main__':

    app.run(debug=True, host='0.0.0.0')