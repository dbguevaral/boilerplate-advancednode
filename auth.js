'use strict';
require('dotenv').config();
const passport = require('passport');
const bcrypt = require('bcrypt');
const { ObjectID } = require('mongodb');
const LocalStrategy = require('passport-local');
const GitHubStrategy = require('passport-github').Strategy;

module.exports = function (app, myDataBase) {

    passport.serializeUser((user, done) => {
        done(null, user._id);
    });
  
    passport.deserializeUser((id, done) => {
        myDataBase.findOne({ _id: new ObjectID(id) }, (err, doc) => {
            done(null, doc);
        });
    });

    passport.use(new GitHubStrategy (
        {
        clientID: process.env.GITHUB_CLIENT_ID,
        clientSecret: process.env.GITHUB_CLIENT_SECRET,
        callbackURL: 'http://localhost:3000/auth/github/callback'
        }, 
        function(accessToken, refreshToken, profile, cb) {
            console.log(profile);
            myDataBase.findOneAndUpdate(
                { id : profile.id },
                {
                    $setOnInsert: {
                        id: profile.id,
                        username: profile.username,
                        name: profile.displayName || 'Diego Guevara',
                        photo: profile.photos[0].value || '',
                        email: Array.isArray(profile.emails) ? profile.emails[0].value : 'No public email',
                        created_on : new Date(),
                        provider: profile.provider || ''
                    },
                    $set: {
                        last_login: new Date()
                    },
                    $inc: {
                        login_count: 1
                    }
                },
                { upsert: true, new: true },
                (err, doc) => {
                    return cb(null, doc.value);
                }
            )
        }
    ));

    passport.use(new LocalStrategy ((username, password, done) => {
        myDataBase.findOne({ username: username }, (err, user) => {
            console.log(`User ${username} attempted to log in.`);
            if (err) { console.error('Database error:', err); return done(err); }
            if (!user) { console.log('User not found'); return done(null, false); }
            if (!bcrypt.compareSync(password, user.password)) { console.log('Incorrect password'); return done(null, false); }
            console.log('Login successful');
            return done(null, user);
        });
    }));
}