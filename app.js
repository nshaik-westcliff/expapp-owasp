const express               =  require('express'),
      expSession            =  require("express-session"),
      app                   =  express(),
      mongoose              =  require("mongoose"),
      passport              =  require("passport"),
      bodyParser            =  require("body-parser"),
      LocalStrategy         =  require("passport-local"),
      passportLocalMongoose =  require("passport-local-mongoose"),
      User                  =  require("./models/user"),
      mongoSanitize         =  require('express-mongo-sanitize'),   // new: NoSQL injection
      rateLimit             =  require('express-rate-limit'),       // new: brute force / DoS
      xss                   =  require('xss-clean'),                // new: XSS
      helmet                =  require('helmet');                   // new: security headers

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
    res.render("register");
});

// changed: Mongoose 9 no longer accepts callbacks, so register uses async/await
app.post("/register", async (req,res)=>{
    try {
        await User.register(new User({username: req.body.username,email: req.body.email,phone: req.body.phone}), req.body.password);
        passport.authenticate("local")(req,res,function(){
            res.redirect("/login");
        });
    } catch (err) {
        console.log(err);
        res.render("register");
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