from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import ValidationError, InputRequired, Length, Email, EqualTo, Regexp

#variables
username_min_length = 1
username_max_length = 50
pwd_min_length = 12
pwd_max_length = 255
email_max_length = 100
role_max_length = 15
<<<<<<< HEAD
mfa_s_max_length = 100
=======
>>>>>>> 22aa0439b5625f5cca46360d2226eeae41df0b8d
mfa_challenge_length = 6

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[InputRequired(), Length(min=username_min_length, max=username_max_length)])
    email = StringField('Email', validators=[InputRequired(), Email(message="Error with email address")])
    password = PasswordField('Password', validators=[InputRequired(), Length(min=pwd_min_length, max=pwd_max_length)])
    confirm_password = PasswordField('Confirm Password', validators=[InputRequired(), EqualTo('password', message="Passwords should match")])
    submit = SubmitField('Register')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[InputRequired(), Length(max=username_max_length)])
    password = PasswordField('Password', validators=[InputRequired(), Length(max=pwd_max_length)])
    submit = SubmitField('Log in')

class MFAVerifyForm(FlaskForm):
    challenge_input = StringField('One time PIN', validators=[InputRequired(), Regexp(regex=r"d{6}", message="Put in 6 digits"), Length(min=mfa_challenge_length, max=mfa_challenge_length)])