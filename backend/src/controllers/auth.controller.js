import User from "../models/user.model.js"
import bcrypt from "bcryptjs"
import { generateToken } from "../lib/utils.js"
import cloudinary from "../lib/cloudinary.js"

export const signup = async (req,res) => {
    const { firstName, lastName, email, password} = req.body
    try {
        if(!firstName || !lastName || !email || !password){
            return res.status(400).json({message : "All fields are mendatory"})
        }

        if (password.length < 6) {
            return res.status(400).json({message: "Password must be at least 6 characters"})
        }

        const user = await User.findOne({email})  
        if (user) return res.status(400).json({message : "Email already exists"})
        const salt = await bcrypt.genSalt(10)
        const hashedPassword = await bcrypt.hash(password, salt)
        const newUser = await new User({
            firstName,
            lastName,
            email,
            password : hashedPassword
        })
        if(newUser){
            generateToken(newUser._id, res)
            await newUser.save()
            res.status(201).json({
                _id:newUser._id,
                firstName: newUser.firstName,
                lastName : newUser.lastName,
                email : newUser.email,
                profilePc : newUser.profilePic
            })
        } else {
            res.status(400).json({message : "Invalid user data"})
        }
    } catch (error) {
        console.log("Error in signup controller", error.message)
        res.status(500).json({message: "Internal Server Error"})
    }
}

export const login = async (req,res) => {
    const {email, password} = req.body
    try {
        const user = await User.findOne({email})
        if(!user){
            return res.status(400).json({message : "Invalid credentials"})
        }
        const isPasswordCorrect = await bcrypt.compare(password, user.password)
        if(!isPasswordCorrect){
            return res.status(400).json({message : "Invalid credentials"})
        }
        generateToken(user._id, res)
        return res.status(200).json({
            _id: user._id,
            firstName: user.firstName,
            lastName: user.lastName,
            email : user.email,
            profilePic : user.profilePic
        })

        
    } catch (error) {
        console.log("Error in login controller", error.message)
        return res.status(500).json({message : "Internal Server Error"})
    }
}

export const logout =  (req,res) => {
    try {
        res.cookie("jwt", "", {maxAge:0})
        res.status(200).json({message: "Logged out succesfully"})
    } catch (error) {
        console.log("Error in logout controller", error.message)
        res.status(500).json({message: "Internal server error"})
    }
}

export const updateProfile = async (req, res) => {
    try {
        const {profilePic} = req.body
        const userId = req.user._id
        if(!profilePic){
            return res.status(400).json({message : "Profile pic is required"})
        }

        const uploadResponse = await cloudinary.uploader.upload(profilePic)
        const updatedUser = await User.findByIdAndUpdate(userId, {profilePic:uploadResponse.secure_url},{new:true})

        res.status(200).json({updatedUser})
        
    } catch (error) {
        console.log("Error in Update profile controller", error.message)
        res.status(500).json({message: "Internal server error"})
    }
}

export const checkAuth = (req, res) => {
    try {
        res.status(200).json(req.user)
    } catch (error) {
        console.log("Error in Check controller", error.message)
        res.status(500).json({message: "Internal server error"})
    }
}