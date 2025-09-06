import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';

const app = express();
const PORT = 5000;
const JWT_SECRET = process.env.JWT_SECRET;


app.use(express.json());
app.use(cookieParser());

app.use(
    cors({
        origin: process.env.BASE_URL,
        credentials: true,
    })
);

const users = [];

//signup route

app.get("/", (req, res) => {
  res.send("Server is running...");
});

app.get("/verify", (req, res) => {
  const token = req.cookies.authToken;
  if (!token) return res.status(401).json({ error: "Not authenticated" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    res.json({ authenticated: true, user: decoded });
  } catch (err) {
    res.status(401).json({ error: "Invalid token" });
  }
});


app.post('/signup', async (req, res) => {
    const {username, password} = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    users.push({username, password: hashedPassword});
    res.json({message: "user created successfully"});
});


//login route

app.post('/login', async (req, res) => {
    const {username, password} = req.body;
    const user = users.find((u) => u.username === username);
    if(!user) return res.status(400).json({error: "user not found"});
     
    const isMatch = await bcrypt.compare(password, user.password);
    if(!isMatch) return res.status(400).json({error: "Invalid credentails"});

    const token = jwt.sign({username}, JWT_SECRET, {expiresIn: "1hr"});
    res.cookie("authToken", token, {
        httpOnly: true,
        secure: false,
        sameSite: 'lax'
    })
    res.json({ message: "Login successful" });
});

//dashboard with protected route

app.get("/dashboard", async(req, res) => {
    const token = req.cookies.authToken;
    if(!token) return res.status(401).json({error: "Not authenticated"});
         
    try {
     const decoded = jwt.verify(token, JWT_SECRET);
     res.json({message: `Welcom ${decoded.username}`});
    } catch (error) {
       res.status(401).json({error: "Invalid token"});
    }
});

//Logout

app.post("/logout", (req, res) => {
   res.clearCookie('authToken');
   res.json({message: "Logged out successfully"})
})

app.listen(PORT, () =>  {
console.log(`Server is running on http:localhost:${PORT}`);
})