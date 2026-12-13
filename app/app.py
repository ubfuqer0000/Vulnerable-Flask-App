from flask import Flask, jsonify, request, Response, render_template, url_for
from flask_sqlalchemy import SQLAlchemy
import jwt
from jwt.exceptions import InvalidTokenError
import json
import datetime
import os
import secrets
from faker import Faker
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash
from docx import Document
import yaml

from tornado.wsgi import WSGIContainer
from tornado.httpserver import HTTPServer
from tornado.ioloop import IOLoop
import base64

app_port = os.environ.get('APP_PORT', 5050)

app = Flask(__name__, template_folder='templates')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config['SECRET_KEY_HMAC'] = app.secret_key
app.config['STATIC_FOLDER'] = None
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), 'Files')

db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key = True)
    username = db.Column(db.String(80), unique = True)
    password = db.Column(db.String(255), unique = True)


    def __repr__(self):
        return "<User {0}>".format(self.username)

class Customer(db.Model):
    id = db.Column(db.Integer, primary_key = True)
    first_name = db.Column(db.String(80))
    last_name = db.Column(db.String(80))
    email = db.Column(db.String(80))
    ccn = db.Column(db.String(80), nullable = True)
    username = db.Column(db.String(80))
    password = db.Column(db.String(255))


    def __repr__(self):
        return "<User {0} {1}>".format(self.first_name, self.last_name)

def setup_users():
    db.create_all()

    if not User.query.first():
        user = User()
        user.username = os.environ.get('ADMIN_USERNAME', 'admin')
        user.password = generate_password_hash(
            os.environ.get('ADMIN_PASSWORD', secrets.token_urlsafe(32))
        )
        db.session.add(user)
        db.session.commit()
    else:
        for user in User.query.all():
            if not user.password.startswith(('pbkdf2:', 'scrypt:')):
                user.password = generate_password_hash(user.password)
        db.session.commit()

    if not Customer.query.first():
        for _ in range(5):
            fake = Faker()
            cust = Customer()
            cust.first_name = fake.first_name()
            cust.last_name = fake.last_name()
            cust.email = fake.simple_profile(sex = None)['mail']
            cust.username = fake.simple_profile(sex = None)['username']
            cust.password = str(base64.b64encode(os.urandom(16)))
            cust.ccn = fake.credit_card_number(card_type=None)
            db.session.add(cust)
            db.session.commit()

with app.app_context():
    setup_users()

def get_exp_date():
    exp_date = datetime.datetime.utcnow() + datetime.timedelta(minutes = 240)
    return exp_date

def verify_jwt(token):
    try:
        jwt.decode(token, app.config['SECRET_KEY_HMAC'], issuer='we45',
                   leeway=10, algorithms=['HS256'])
        return True
    except InvalidTokenError:
        return False


@app.errorhandler(404)
def pnf(e):
    return jsonify({'Error': 'Page not found'}), 404

def has_no_empty_params(rule):
    default = rule.defaults if rule.defaults is not None else ()
    arguments = rule.arguments if rule.arguments is not None else ()
    return len(default) >= len(arguments)

@app.route('/', methods = ['GET'])
def sitemap():
    links = []
    for rule in app.url_map.iter_rules():
        print(rule)
        if ("GET" in rule.methods or "POST" in rule.methods) and has_no_empty_params(rule):
            if not 'static' in rule.endpoint:
                url = url_for(rule.endpoint, **(rule.defaults or {}))
                links.append((url, rule.endpoint, ','.join(rule.methods)))

    return render_template('index.html', urls = links)


@app.route('/register/user', methods = ['POST'])
def reg_customer():
    try:
        content = request.json
        if content:
            username = content['username']
            password = content['password']
            if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
                return jsonify({'Error': 'Invalid username or password'}), 400
            new_user = User(username=username, password=generate_password_hash(password))
            db.session.add(new_user)
            db.session.commit()
            user_created = 'User: {0} has been created'.format(username)
            return jsonify({'Created': user_created}),200
    except Exception:
        db.session.rollback()
        return jsonify({'Error': 'Unable to create user'}), 400

@app.route('/register/customer', methods = ['POST'])
def reg_user():
    try:
        content = request.json
        if content:
            username = content['username']
            password = content['password']
            first_name = content['first_name']
            last_name = content['last_name']
            email = content['email']
            ccn = content['ccn']
            cust = Customer(first_name=first_name, last_name=last_name, email=email,
                            username=username, password=generate_password_hash(password), ccn=ccn)
            db.session.add(cust)
            db.session.commit()
            user_created = 'Customer: {0} has been created'.format(username)
            return jsonify({'Created': user_created}),200
    except Exception:
        db.session.rollback()
        return jsonify({'Error': 'Unable to create customer'}), 400


@app.route('/login', methods = ['POST'])
def login():
    '''
    You will need to authenticate to this URI first. You will need to pass a JSON body with a username and password key.
    If you enter a valid username and password, a JWT token is returned in the HTTP Response in the Authorization header.
    This token can be used for subsequent requests.
    '''
    try:
        content = request.json
        username = content['username']
        password = content['password']
        auth_user = User.query.filter_by(username=username).first()
        if auth_user and check_password_hash(auth_user.password, password):
            auth_token = jwt.encode({'user': username, 'exp': get_exp_date(), 'nbf': datetime.datetime.utcnow(), 'iss': 'we45', 'iat': datetime.datetime.utcnow()}, app.config['SECRET_KEY_HMAC'], algorithm='HS256')
            resp = Response(json.dumps({'Authenticated': True, "User": username}))
            #resp.set_cookie('SESSIONID', auth_token)
            resp.headers['Authorization'] = "{0}".format(auth_token)
            resp.status_code = 200
            resp.mimetype = 'application/json'
            return resp
        else:
            return jsonify({'Error': 'No User here...'}),404
    except Exception:
        return jsonify({'Error': 'Unable to recognize Input'}),404

@app.route('/fetch/customer', methods = ['POST'])
def fetch_customer():
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({'Error': 'Not Authenticated!'}),403
    else:
        if not verify_jwt(token):
            return jsonify({'Error': 'Invalid Token'}),403
        else:
            content = request.json
            if content:
                customer_id = content['id']
                customer_record = Customer.query.get(customer_id)
                customer_dict = {'id': customer_record.id, 'firstname': customer_record.first_name,
                                 'lastname': customer_record.last_name, 'email': customer_record.email,
                                 'cc_num': customer_record.ccn, 'username': customer_record.username
                                }
                if customer_record:
                    return jsonify(customer_dict),200
                else:
                    return jsonify({'Error': 'No Customer Found'}),404
            else:
                return jsonify({'Error': 'Invalid Request'}),400


@app.route('/get/<cust_id>', methods = ['GET'])
def get_customer(cust_id):
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({'Error': 'Not Authenticated!'}), 403
    else:
        if not verify_jwt(token):
            return jsonify({'Error': 'Invalid Token'}), 403
        else:
            if cust_id:
                customer_record = Customer.query.get(cust_id)
                if customer_record:
                    customer_dict = {'id': customer_record.id, 'firstname': customer_record.first_name,
                                 'lastname': customer_record.last_name, 'email': customer_record.email,
                                 'cc_num': customer_record.ccn, 'username': customer_record.username
                                }
                    return jsonify(customer_dict),200
                else:
                    return jsonify({'Error': 'No Customer Found'}),404
            else:
                return jsonify({'Error': 'Invalid Request'}),400




@app.route('/search', methods = ['POST'])
def search_customer():
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({'Error': 'Not Authenticated!'}),403
    else:
        if not verify_jwt(token):
            return jsonify({'Error': 'Invalid Token'}),403
        else:
            content = request.json
            results = []
            if content:
                try:
                    search_term = content['search']
                    if not isinstance(search_term, str) or len(search_term) > 80:
                        return jsonify({'Error': 'Invalid search term'}), 400
                    search_query = db.session.query(
                        Customer.first_name, Customer.last_name, Customer.username
                    ).filter(Customer.username == search_term)
                    results = [list(result) for result in search_query.all()]
                    return jsonify(results),200
                except (KeyError, TypeError):
                    return jsonify({'Error': 'Invalid search request'}), 400


@app.route("/xxe")
def index():
    return render_template(
        'test.html')


@app.route("/xxe_uploader", methods=['GET', 'POST'])  # /<string:name>/")
def hello():
    if request.method == 'POST':

        f = request.files['file']
        fname = secure_filename(f.filename)
        if not fname:
            return jsonify({'Error': 'Invalid file name'}), 400
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], secrets.token_hex(16) + fname)
        f.save(file_path)  # save file locally

        # Access saved file
        document = Document(file_path)
        content = '\n'.join(para.text for para in document.paragraphs)

        return render_template('view.html', name=content)
    return render_template('view.html', name='')

@app.route("/yaml")
def yaml_upload():
    return render_template(
        'yaml_test.html')

@app.route("/yaml_hammer", methods = ['POST'])
def yaml_hammer():
    if request.method == "POST":
        f = request.files['file']
        fname = secure_filename(f.filename)
        if not fname:
            return jsonify({'Error': 'Invalid file name'}), 400
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], secrets.token_hex(16) + fname)
        f.save(file_path)  # save file locally

        with open(file_path, 'r') as yfile:
            y = yfile.read()

        try:
            ydata = yaml.safe_load(y)
        except yaml.YAMLError:
            return jsonify({'Error': 'Invalid YAML file'}), 400

    return render_template('view.html', name = json.dumps(ydata))



if __name__ == "__main__":
    http_server = HTTPServer(WSGIContainer(app))
    http_server.listen(app_port)
    IOLoop.instance().start()
