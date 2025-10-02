const express = require('express');
const cors = require('cors');
const path = require('path');
const { TelegramClient } = require('telegram');
const { StringSession } = require('telegram/sessions');
const { Api } = require('telegram/tl');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors({
  origin: ['http://localhost:3000', 'http://localhost:3001'],
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));

// Serve static files from public directory
app.use(express.static(path.join(__dirname, 'public')));

// Store active Telegram clients and sessions
const clients = new Map();
const sessions = new Map();
const pendingAuth = new Map();

// Utility functions
const cleanPhoneNumber = (phone) => {
  return phone.replace(/[^\d+]/g, '');
};

const generateSessionId = () => {
  return crypto.randomBytes(16).toString('hex');
};

const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// API Routes

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Create Telegram client
app.post('/api/telegram/create-client', async (req, res) => {
  try {
    const { apiId, apiHash } = req.body;
    
    if (!apiId || !apiHash) {
      return res.json({ success: false, error: 'API ID and API Hash are required' });
    }

    const sessionId = generateSessionId();
    const stringSession = new StringSession('');
    
    const client = new TelegramClient(stringSession, parseInt(apiId), apiHash, {
      connectionRetries: 5,
    });

    try {
      await client.connect();
      
      clients.set(sessionId, client);
      sessions.set(sessionId, { 
        apiId: parseInt(apiId), 
        apiHash, 
        stringSession,
        authenticated: false 
      });
      
      console.log(`Client created with session ID: ${sessionId}`);
      res.json({ success: true, sessionId });
    } catch (error) {
      console.error('Connection error:', error);
      res.json({ success: false, error: `Connection failed: ${error.message}` });
    }
  } catch (error) {
    console.error('Error creating client:', error);
    res.json({ success: false, error: error.message });
  }
});

// Send verification code
app.post('/api/telegram/send-code', async (req, res) => {
  try {
    const { sessionId, phoneNumber } = req.body;
    
    if (!sessionId || !phoneNumber) {
      return res.json({ success: false, error: 'Session ID and phone number are required' });
    }

    const client = clients.get(sessionId);
    const sessionData = sessions.get(sessionId);
    
    if (!client || !sessionData) {
      return res.json({ success: false, error: 'Invalid session ID or client not connected' });
    }

    const cleanPhone = cleanPhoneNumber(phoneNumber);
    
    try {
      const result = await client.invoke(
        new Api.auth.SendCode({
          phoneNumber: cleanPhone,
          apiId: sessionData.apiId,
          apiHash: sessionData.apiHash,
          settings: new Api.CodeSettings({
            allowFlashcall: false,
            currentNumber: false,
            allowAppHash: false,
          }),
        })
      );

      pendingAuth.set(sessionId, {
        phoneNumber: cleanPhone,
        phoneCodeHash: result.phoneCodeHash
      });

      console.log(`Verification code sent to ${cleanPhone}`);
      res.json({ 
        success: true, 
        phoneCodeHash: result.phoneCodeHash 
      });
    } catch (error) {
      console.error('Send code error:', error);
      res.json({ success: false, error: `Failed to send code: ${error.message}` });
    }
  } catch (error) {
    console.error('Error in send-code endpoint:', error);
    res.json({ success: false, error: error.message });
  }
});

// Sign in with code/password
app.post('/api/telegram/sign-in', async (req, res) => {
  try {
    const { sessionId, phoneNumber, phoneCode, phoneCodeHash, password } = req.body;
    
    const client = clients.get(sessionId);
    const sessionData = sessions.get(sessionId);
    const authData = pendingAuth.get(sessionId);
    
    if (!client || !sessionData) {
      return res.json({ success: false, error: 'Invalid session ID or client not connected' });
    }

    const cleanPhone = cleanPhoneNumber(phoneNumber);

    try {
      let result;
      
      if (phoneCode && (phoneCodeHash || authData?.phoneCodeHash) && !password) {
        // Sign in with phone code
        result = await client.invoke(
          new Api.auth.SignIn({
            phoneNumber: cleanPhone,
            phoneCodeHash: phoneCodeHash || authData.phoneCodeHash,
            phoneCode: phoneCode,
          })
        );
        
        sessionData.authenticated = true;
        sessionData.user = result.user;
        pendingAuth.delete(sessionId);
        
        console.log(`User authenticated: ${result.user.firstName} ${result.user.lastName}`);
        res.json({ success: true, user: result.user });
        
      } else if (password) {
        // Handle 2FA password
        const passwordSrpResult = await client.invoke(
          new Api.account.GetPassword()
        );
        
        const { computeCheck } = require('telegram/Password');
        result = await client.invoke(
          new Api.auth.CheckPassword({
            password: await computeCheck(passwordSrpResult, password),
          })
        );
        
        sessionData.authenticated = true;
        sessionData.user = result.user;
        pendingAuth.delete(sessionId);
        
        console.log(`2FA authentication successful for user: ${result.user.firstName}`);
        res.json({ success: true, user: result.user });
      } else {
        res.json({ success: false, error: 'Missing required parameters' });
      }
      
    } catch (error) {
      console.error('Sign in error:', error);
      if (error.message.includes('SESSION_PASSWORD_NEEDED')) {
        res.json({ success: false, needsPassword: true });
      } else if (error.message.includes('PHONE_CODE_INVALID')) {
        res.json({ success: false, error: 'Invalid verification code' });
      } else if (error.message.includes('PASSWORD_HASH_INVALID')) {
        res.json({ success: false, error: 'Invalid 2FA password' });
      } else {
        res.json({ success: false, error: error.message });
      }
    }
  } catch (error) {
    console.error('Error in sign-in endpoint:', error);
    res.json({ success: false, error: error.message });
  }
});

// Get available groups/channels from user's account
app.get('/api/telegram/groups/:sessionId', async (req, res) => {
  try {
    const { sessionId } = req.params;
    
    const client = clients.get(sessionId);
    const sessionData = sessions.get(sessionId);
    
    if (!client || !sessionData || !sessionData.authenticated) {
      return res.json({ success: false, error: 'Not authenticated or invalid session' });
    }

    try {
      const dialogs = await client.getDialogs({ limit: 100 });
      const groups = [];
      
      for (const dialog of dialogs) {
        const entity = dialog.entity;
        if (entity && (
          entity.className === 'Channel' || 
          entity.className === 'Chat' ||
          (entity.className === 'User' && entity.bot)
        )) {
          let participantsCount = dialog.participantsCount || 0;
          
          // Try to get accurate participant count for channels
          if (entity.className === 'Channel' && !entity.broadcast) {
            try {
              const fullChannel = await client.invoke(
                new Api.channels.GetFullChannel({ channel: entity })
              );
              participantsCount = fullChannel.fullChat.participantsCount || 0;
            } catch (error) {
              console.warn(`Could not get participant count for ${entity.title}:`, error.message);
              // Keep the dialog count as fallback
            }
          }
          
          groups.push({
            id: entity.id.toString(),
            title: entity.title || entity.firstName || 'Unknown',
            username: entity.username || '',
            type: entity.className,
            participantsCount: participantsCount
          });
        }
      }
      
      // Sort by participant count
      groups.sort((a, b) => b.participantsCount - a.participantsCount);

      console.log(`Found ${groups.length} groups/channels`);
      res.json({ success: true, groups });
      
    } catch (error) {
      console.error('Error getting groups:', error);
      res.json({ success: false, error: `Failed to load groups: ${error.message}` });
    }
    
  } catch (error) {
    console.error('Error in get-groups endpoint:', error);
    res.json({ success: false, error: error.message });
  }
});

// Extract users from group/channel with enhanced options
app.post('/api/telegram/extract-users', async (req, res) => {
  try {
    const { 
      sessionId, 
      groupName, 
      groupId,
      extractOptions = {
        includeUsername: true,
        includeName: true,
        includePhone: true,
        includeBio: true
      },
      removeDuplicates = true
    } = req.body;
    
    const client = clients.get(sessionId);
    const sessionData = sessions.get(sessionId);
    
    if (!client || !sessionData || !sessionData.authenticated) {
      return res.json({ success: false, error: 'Not authenticated or invalid session' });
    }

    if (!groupName?.trim() && !groupId) {
      return res.json({ success: false, error: 'Group name or ID is required' });
    }

    let entity;
    let cleanGroupName = '';

    try {
      if (groupId) {
        entity = await client.getEntity(parseInt(groupId));
        cleanGroupName = entity.title || entity.username || groupId;
      } else {
        cleanGroupName = groupName.trim();
        if (cleanGroupName.startsWith('@')) {
          cleanGroupName = cleanGroupName.substring(1);
        }
        if (cleanGroupName.includes('t.me/')) {
          cleanGroupName = cleanGroupName.split('t.me/')[1].split('?')[0];
        }
        if (cleanGroupName.includes('joinchat/') || cleanGroupName.includes('+')) {
          return res.json({ success: false, error: 'Private group invite links are not supported. Please use public group usernames or load from available groups.' });
        }
        entity = await client.getEntity(cleanGroupName);
      }

      console.log(`Extracting users from: ${cleanGroupName}`);
      console.log(`Found entity: ${entity.title || entity.username}`);
      
      const users = [];
      let totalParticipants = 0;
      
      if (entity.className === 'Channel') {
        try {
          const fullChannel = await client.invoke(
            new Api.channels.GetFullChannel({ channel: entity })
          );
          totalParticipants = fullChannel.fullChat.participantsCount;
          console.log(`Channel has ${totalParticipants} participants`);
        } catch (error) {
          console.warn('Could not get participant count:', error.message);
        }
      }

      let offset = 0;
      const limit = 200;
      let hasMore = true;
      let extractedCount = 0;
      const maxUsers = 10000;

      while (hasMore && extractedCount < maxUsers) {
        try {
          let participants;
          
          if (entity.className === 'Channel') {
            participants = await client.invoke(
              new Api.channels.GetParticipants({
                channel: entity,
                filter: new Api.ChannelParticipantsRecent(),
                offset: offset,
                limit: limit,
                hash: 0,
              })
            );
          } else {
            const chatFull = await client.invoke(
              new Api.messages.GetFullChat({ chatId: entity.id })
            );
            participants = chatFull.users;
            hasMore = false;
          }

          const userList = participants.users || participants;
          
          if (!userList || userList.length === 0) {
            hasMore = false;
            break;
          }

          for (const user of userList) {
            if (!user.bot && !user.deleted && user.className === 'User') {
              const userData = {
                id: user.id.toString(),
                accessHash: user.accessHash ? user.accessHash.toString() : '',
                premium: user.premium || false,
                verified: user.verified || false,
              };

              if (extractOptions.includeUsername) {
                userData.username = user.username || '';
              }
              if (extractOptions.includeName) {
                userData.firstName = user.firstName || '';
                userData.lastName = user.lastName || '';
              }
              if (extractOptions.includePhone) {
                userData.phone = user.phone || '';
              }
              if (extractOptions.includeBio) {
                userData.bio = '';
                // Bio extraction would require additional API calls
                // For now, we'll leave it empty but structure is ready
              }

              users.push(userData);
              extractedCount++;
            }
          }

          offset += limit;
          await delay(1000);
          
          console.log(`Extracted ${extractedCount} users so far...`);
          
        } catch (batchError) {
          console.error('Error in batch extraction:', batchError.message);
          if (batchError.message.includes('CHAT_ADMIN_REQUIRED')) {
            return res.json({ 
              success: false, 
              error: 'Admin access required to extract users from this group/channel' 
            });
          }
          hasMore = false;
        }
      }

      // Remove duplicates if requested
      let finalUsers = users;
      if (removeDuplicates) {
        const seen = new Set();
        finalUsers = users.filter(user => {
          const key = user.id || user.username || user.phone;
          if (seen.has(key)) {
            return false;
          }
          seen.add(key);
          return true;
        });
        console.log(`Removed ${users.length - finalUsers.length} duplicates`);
      }

      // Add source group name to each user for single group extraction
      const usersWithSourceGroup = finalUsers.map(user => ({
        ...user,
        sourceGroup: entity.title || entity.username || cleanGroupName
      }));

      console.log(`Successfully extracted ${finalUsers.length} users from ${cleanGroupName}`);
      res.json({ 
        success: true, 
        users: usersWithSourceGroup,
        total: finalUsers.length,
        duplicatesRemoved: removeDuplicates ? users.length - finalUsers.length : 0,
        groupInfo: {
          title: entity.title || entity.username,
          username: entity.username,
          participantCount: totalParticipants
        }
      });
      
    } catch (entityError) {
      console.error('Entity error:', entityError);
      if (entityError.message.includes('USERNAME_NOT_OCCUPIED')) {
        res.json({ success: false, error: 'Group/channel not found. Please check the username.' });
      } else if (entityError.message.includes('CHANNEL_PRIVATE')) {
        res.json({ success: false, error: 'This is a private group/channel. You need to be a member to extract users.' });
      } else {
        res.json({ success: false, error: `Cannot access group/channel: ${entityError.message}` });
      }
    }
    
  } catch (error) {
    console.error('Error extracting users:', error);
    res.json({ success: false, error: error.message });
  }
});

// Batch extract users from multiple groups
app.post('/api/telegram/batch-extract-users', async (req, res) => {
  try {
    const { 
      sessionId, 
      groups, 
      extractOptions = {
        includeUsername: true,
        includeName: true,
        includePhone: true,
        includeBio: true
      },
      removeDuplicates = true
    } = req.body;
    
    const client = clients.get(sessionId);
    const sessionData = sessions.get(sessionId);
    
    if (!client || !sessionData || !sessionData.authenticated) {
      return res.json({ success: false, error: 'Not authenticated or invalid session' });
    }

    if (!groups || !Array.isArray(groups) || groups.length === 0) {
      return res.json({ success: false, error: 'Groups array is required' });
    }

    const allUsers = [];
    const groupResults = [];
    const seen = new Set();

    for (const group of groups) {
      try {
        const response = await fetch(`${req.protocol}://${req.get('host')}/api/telegram/extract-users`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sessionId,
            groupName: group.name,
            groupId: group.id,
            extractOptions,
            removeDuplicates: false // We'll handle duplicates at the end
          })
        });

        const data = await response.json();
        
        if (data.success) {
          groupResults.push({
            groupName: group.name || group.id,
            success: true,
            userCount: data.users.length,
            groupInfo: data.groupInfo
          });
          
          // Add users to combined list
          for (const user of data.users) {
            const key = user.id || user.username || user.phone;
            if (!removeDuplicates || !seen.has(key)) {
              allUsers.push({
                ...user,
                sourceGroup: data.groupInfo?.title || group.name || group.id
              });
              if (removeDuplicates) {
                seen.add(key);
              }
            }
          }
        } else {
          groupResults.push({
            groupName: group.name || group.id,
            success: false,
            error: data.error,
            userCount: 0
          });
        }
      } catch (error) {
        groupResults.push({
          groupName: group.name || group.id,
          success: false,
          error: error.message,
          userCount: 0
        });
      }
    }

    console.log(`Batch extraction completed: ${allUsers.length} total users from ${groups.length} groups`);
    res.json({ 
      success: true, 
      users: allUsers,
      total: allUsers.length,
      groupResults,
      duplicatesRemoved: removeDuplicates ? 'Calculated during extraction' : 0
    });
    
  } catch (error) {
    console.error('Error in batch extraction:', error);
    res.json({ success: false, error: error.message });
  }
});

// Send message to user
app.post('/api/telegram/send-message', async (req, res) => {
  try {
    const { sessionId, userId, username, message } = req.body;
    
    const client = clients.get(sessionId);
    const sessionData = sessions.get(sessionId);
    
    if (!client || !sessionData || !sessionData.authenticated) {
      return res.json({ success: false, error: 'Not authenticated or invalid session' });
    }

    if (!message?.trim()) {
      return res.json({ success: false, error: 'Message is required' });
    }

    try {
      let entity;
      
      if (username && username.trim()) {
        const cleanUsername = username.startsWith('@') ? username.substring(1) : username;
        entity = await client.getEntity(cleanUsername);
      } else if (userId) {
        entity = await client.getEntity(parseInt(userId));
      } else {
        return res.json({ success: false, error: 'Username or User ID is required' });
      }

      const result = await client.sendMessage(entity, {
        message: message.trim(),
      });
      
      console.log(`Message sent to ${username || userId}`);
      res.json({ success: true, messageId: result.id });
      
    } catch (messageError) {
      console.error('Message send error:', messageError);
      
      if (messageError.message.includes('USER_PRIVACY_RESTRICTED')) {
        res.json({ success: false, error: 'User privacy settings prevent messaging' });
      } else if (messageError.message.includes('FLOOD_WAIT')) {
        const waitTime = messageError.seconds || 60;
        res.json({ success: false, error: `Rate limited. Wait ${waitTime} seconds` });
      } else if (messageError.message.includes('PEER_ID_INVALID')) {
        res.json({ success: false, error: 'User not found or not accessible' });
      } else if (messageError.message.includes('USER_IS_BLOCKED')) {
        res.json({ success: false, error: 'You are blocked by this user' });
      } else {
        res.json({ success: false, error: `Failed to send message: ${messageError.message}` });
      }
    }
    
  } catch (error) {
    console.error('Error in send-message endpoint:', error);
    res.json({ success: false, error: error.message });
  }
});

// Get session status
app.get('/api/telegram/session/:sessionId', (req, res) => {
  const { sessionId } = req.params;
  const client = clients.get(sessionId);
  const sessionData = sessions.get(sessionId);
  
  res.json({
    exists: !!client,
    connected: !!client?.connected,
    authenticated: !!sessionData?.authenticated,
    user: sessionData?.user || null
  });
});

// Disconnect and cleanup session
app.post('/api/telegram/disconnect', async (req, res) => {
  try {
    const { sessionId } = req.body;
    
    const client = clients.get(sessionId);
    if (client) {
      try {
        await client.disconnect();
      } catch (error) {
        console.warn(`Error disconnecting client ${sessionId}:`, error.message);
      }
      clients.delete(sessionId);
    }
    
    sessions.delete(sessionId);
    pendingAuth.delete(sessionId);
    
    console.log(`Session ${sessionId} disconnected and cleaned up`);
    res.json({ success: true });
  } catch (error) {
    console.error('Error disconnecting:', error);
    res.json({ success: false, error: error.message });
  }
});

// Serve index.html for all other routes (React app)
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Error handling middleware
app.use((error, req, res, next) => {
  console.error('Unhandled error:', error);
  res.status(500).json({ success: false, error: 'Internal server error' });
});

// Graceful shutdown
const gracefulShutdown = async () => {
  console.log('Shutting down server gracefully...');
  
  for (const [sessionId, client] of clients.entries()) {
    try {
      await client.disconnect();
      console.log(`Disconnected client ${sessionId}`);
    } catch (error) {
      console.error(`Error disconnecting client ${sessionId}:`, error.message);
    }
  }
  
  clients.clear();
  sessions.clear();
  pendingAuth.clear();
  
  process.exit(0);
};

process.on('SIGINT', gracefulShutdown);
process.on('SIGTERM', gracefulShutdown);

// Start server
app.listen(PORT, () => {
  console.log(`🚀 Telegram Tool Server running on port ${PORT}`);
  console.log(`📱 Access the web app at: http://localhost:${PORT}`);
  console.log(`🔧 API endpoints available at: http://localhost:${PORT}/api/`);
  console.log(`💡 Make sure you have your Telegram API credentials ready!`);
});