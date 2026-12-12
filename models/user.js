const mongoose = require("mongoose");
// changed: .default needed for passport-local-mongoose v9
const passportLocalMongoose = require("passport-local-mongoose").default;
const UserSchema = new mongoose.Schema({
    username:String,
    password:String,
    email:String,
    phone:Number
}) ;
UserSchema.plugin(passportLocalMongoose); //also auto salt and hash password
module.exports = mongoose.model("User",UserSchema);