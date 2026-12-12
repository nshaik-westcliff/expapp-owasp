const express               =  require('express'),
      expSession            =  require("express-session"),
      app                   =  express(),
      mongoose              =  require("mongoose"),
      passport              =  require("passport"),
      bodyParser            =  require("body-parser"),
      LocalStrategy         =  require("passport-local"),
      passportLocalMongoose =  require("passport-local-mongoose"),
      User                  =  require("./models/user"),
      mongoSanitize         =  require('express-mongo-sanitize'),   // NoSQL injection
      rateLimit             =  require('express-rate-limit'),       // brute force / DoS
      xss                   =  require('xss-clean'),                // XSS
      helmet                =  require('helmet'),                   // security headers
      { check, validationResult } = require('express-validator');   // new: signup validation (extra exercise)

//Connecting database
mongoose.connect("mongodb://localhost/auth_demo");

app.use(expSession({
    secret:"mysecret",       //decode or encode session
    resave: false,
    saveUninitialized:true,  // changed (slide 27)
    cookie: {
        httpOnly: true,      // JavaScript can't read the cookie (protects from XSS cookie theft)
        // slide 27 says secure: true, but secure cookies only work over HTTPS,
        // so login would break on http://localhost. Secure only in production.
        secure: process.env.NODE_ENV === 'production',
        maxAge: 10 * 60 * 1000 // 10 minutes (the slide's 1*60*1000 is only 1 minute)
    }
}))

passport.serializeUser(User.serializeUser());       //session encoding
passport.deserializeUser(User.deserializeUser());   //session decoding
passport.use(new LocalStrategy(User.authenticate()));
app.set("view engine","ejs");
app.use(bodyParser.urlencoded(
      { extended:true }
))
app.use(passport.initialize());
app.use(passport.session());
app.use(express.static("public"));


//=======================
//      O W A S P
//=======================
// Data Sanitization against NoSQL Injection Attacks
app.use(mongoSanitize());

// Preventing Brute Force & DOS Attacks - Rate Limiting
const limit = rateLimit({
    max: 100,// max requests
    windowMs: 60 * 60 * 1000, // 1 Hour of 'ban' / lockout
    message: 'Too many requests' // message to send
});
app.use('/login', limit); // Setting limiter on the login route

// Preventing DOS Attacks - Body Parser
app.use(express.json({ limit: '10kb' })); // Body limit is 10kb

// Data Sanitization against XSS attacks
app.use(xss());

// Helmet to secure connection and data
app.use(helmet());


//=======================
//      R O U T E S
//=======================
app.get("/", (req,res) =>{
    res.render("home");
})
app.get("/userprofile" ,(req,res) =>{
    res.render("userprofile");
})
//Auth Routes
app.get("/login",(req,res)=>{
    res.render("login");
});
app.post("/login",passport.authenticate("local",{
    successRedirect:"/userprofile",
    failureRedirect:"/login"
}),function (req, res){
});
app.get("/register",(req,res)=>{
    res.render("register", { errors: {}, data: {} });
});

// new (extra exercise): validation rules for the sign up form
const registerRules = [
    check('username')
        .trim()
        .isLength({ min: 4, max: 20 }).withMessage('Username must be 4 to 20 characters')
        .isAlphanumeric().withMessage('Username can only contain letters and numbers'),
    check('password')
        .isStrongPassword({ minLength: 8, minLowercase: 1, minUppercase: 1, minNumbers: 1, minSymbols: 1 })
        .withMessage('Password must be at least 8 characters with an uppercase letter, a lowercase letter, a number and a symbol'),
    check('email')
        .optional({ checkFalsy: true })
        .isEmail().withMessage('Please enter a valid email'),
    check('phone')
        .optional({ checkFalsy: true })
        .isNumeric().withMessage('Phone can only contain numbers')
];

// changed: validation first; Mongoose 9 no longer accepts callbacks, so register uses async/await
app.post("/register", registerRules, async (req,res)=>{
    const result = validationResult(req);
    if (!result.isEmpty()) {
        // show each error next to its field, and keep what the user typed (except the password)
        return res.render("register", { errors: result.mapped(), data: req.body });
    }
    try {
        await User.register(new User({username: req.body.username,email: req.body.email,phone: req.body.phone}), req.body.password);
        passport.authenticate("local")(req,res,function(){
            res.redirect("/login");
        });
    } catch (err) {
        console.log(err);
        // e.g. "A user with the given username is already registered"
        res.render("register", { errors: { username: { msg: err.message } }, data: req.body });
    }
});
// changed: Passport 0.7 requires a callback in req.logout()
app.get("/logout",(req,res,next)=>{
    req.logout(function(err){
        if(err){ return next(err); }
        res.redirect("/");
    });
});
function isLoggedIn(req,res,next) {
    if(req.isAuthenticated()){
        return next();
    }
    res.redirect("/login");
}

//Listen On Server
app.listen(process.env.PORT || 3000,function (err) {
    if(err){
        console.log(err);
    }else {
        console.log("Server Started At Port 3000");
    }
});