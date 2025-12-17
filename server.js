const express = require("express")
const path = require("path")
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')

const {open} = require("sqlite")
const sqlite3 = require("sqlite3")

const cors = require("cors")
const app = express()
app.use(cors())
app.use(express.json())

const dbPath = path.join(__dirname, "snippets.db")
let db = null

const SECRET_KEY = 'SNIPPET_SECRET_KEY'

const initializeDbAndServer = async () => {
    try {
        db = await open({
            filename: dbPath,
            driver: sqlite3.Database,
        });
        app.listen(3000, () => {
            console.log("Server running at http://localhost:3000/")
        });
    } catch (e) {
        console.log(`DB error : ${e.message}`);
        process.exit(1);
    }
}
initializeDbAndServer()

const authenticateToken = (request, response, next) => {
    const authHeader = request.headers['authorization']
    if(authHeader === undefined){
        response.status(401)
        response.send('Invalid JWT Token')
    } else {
        jwt.verify(authHeader, SECRET_KEY, (error, payload) => {
            if(error){
                response.status(401)
                response.send('Invalid JWT Token')
            } else {
                request.userId = payload.userId
                next()
            }
        })
    }
}

app.post('/api/register', async (request, response) => {
  const {username, email, password} = request.body

  if (!username || !email || !password) {
    response.status(400).send('Invalid input')
    return
  }

  const checkUserQuery = `
    SELECT
      *
    FROM
      users
    WHERE
      email = ?;
  `
  const existingUser = await db.get(checkUserQuery, [email])

  if (existingUser !== undefined) {
    response.status(400).send('User already exists')
    return
  }

  const hashedPassword = await bcrypt.hash(password, 10)

  const createUserQuery = `
    INSERT INTO users
      (username, email, password)
    VALUES
      (?, ?, ?);
  `
  await db.run(createUserQuery, [username, email, hashedPassword])

  response.send({message: 'User registered successfully'})
})


app.post('/api/login', async (request, response) => {
    const {email, password} = request.body

    const getUserQuery = `
        SELECT
            *
        FROM
            users
        WHERE
            email = ?`
    const user = await db.get(getUserQuery, [email])

    if(user === undefined){
        response.status(400)
        response.send('Invalid user')
        return
    }

    const isPasswordMatched = await bcrypt.compare(password, user.password)

    if(!isPasswordMatched){
        response.status(400)
        response.send('Invalid password')
        return
    }

    const payload = {userId: user.id}
    const token = jwt.sign(payload, SECRET_KEY)
    response.send({token})
})

app.post('/api/snippets', authenticateToken, async (request, response) => {
    const {title, code, language, is_public} = request.body
    const userId = request.userId
    
    const createSnippetQuery = `
        INSERT INTO snippets
            (title, code, language, is_public, user_id)
        VALUES
            (?, ?, ?, ?, ?);`
    
    await db.run(createSnippetQuery, [
        title,
        code,
        language,
        is_public ? 1 : 0,
        userId,
    ])

    response.send("Snippet created successfully");
})

app.get('/api/snippets', async (request, response) => {
    const getPublicSnippetQuery = `
        SELECT
            id,
            title,
            code,
            language
        FROM
            snippets
        WHERE
            is_public = 1;`
    
    const snippets = await db.all(getPublicSnippetQuery)
    response.send(snippets)
})


app.get('/api/snippets/me', authenticateToken, async (request, response) => {
    const userId = request.userId
    const getMySnippetsQuery = `
        SELECT
            id,
            title,
            code,
            language
        FROM
            snippets
        WHERE
            user_id = ?;`
    
    const snippets = await db.all(getMySnippetsQuery, [userId])
    response.send(snippets)
})


app.get("/api/users", async (req, res) => {
  try {
    const getUsersQuery = `
      SELECT 
        *
      FROM 
        users
    `
    const users = await db.all(getUsersQuery)

    res.status(200).json(users)
  } catch (error) {
    res.status(500).json({ error: "Failed to fetch users" })
  }
})
