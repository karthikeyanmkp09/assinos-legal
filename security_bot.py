"""
Discord Security Bot (discord.py 2.x)

Features
  - Anti-spam: message flood + duplicate message detection -> timeout
  - Anti-raid: join-rate detection -> temporary raid mode (auto-kick joiners)
  - Minimum account age check on join
  - Discord invite link blocking
  - Mass-mention blocking
  - Warning system with auto-escalation (timeout -> kick)
  - Slash commands: /setlog /warn /warnings /clearwarnings /purge /lockdown /unlock
  - Moderation log channel

Setup
  1. pip install -U discord.py python-dotenv
  2. Create a bot at https://discord.com/developers/applications
     - Bot tab -> enable "Server Members Intent" and "Message Content Intent"
  3. Put your token in a .env file:   DISCORD_TOKEN=your_token_here
  4. Invite the bot with permissions: Manage Messages, Manage Channels,
     Moderate Members, Kick Members, View Channels, Send Messages, Read Message History
     (scopes: bot + applications.commands)
  5. Make sure the bot's role is ABOVE the roles it needs to moderate.
  6. python security_bot.py
"""

import os
import re
import json
import time
import asyncio
from collections import defaultdict, deque
from datetime import timedelta, datetime, timezone

import discord
from discord import app_commands
from discord.ext import commands

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# ----------------------------- CONFIG ---------------------------------------

TOKEN = os.getenv("DISCORD_TOKEN")
DATA_FILE = "security_data.json"

SPAM_COUNT = 5               # messages ...
SPAM_WINDOW = 7              # ... within this many seconds = spam
DUPLICATE_COUNT = 3          # identical messages within SPAM_WINDOW = spam
SPAM_TIMEOUT_MIN = 10

MAX_MENTIONS = 5             # mentions per message before action

RAID_JOIN_COUNT = 8          # joins ...
RAID_JOIN_WINDOW = 10        # ... within this many seconds = raid
RAID_MODE_SECONDS = 300      # raid mode duration (new joiners get kicked)

MIN_ACCOUNT_AGE_DAYS = 3     # kick accounts younger than this (0 to disable)

WARN_TIMEOUT_AT = 3          # warnings before auto-timeout
WARN_KICK_AT = 5             # warnings before auto-kick
WARN_TIMEOUT_MIN = 60

BLOCK_INVITES = True
INVITE_RE = re.compile(
    r"(discord(?:app)?\.com/invite|discord\.gg|discord\.me|discord\.io)/[A-Za-z0-9-]+",
    re.IGNORECASE,
)

# ----------------------------- STORAGE --------------------------------------

def load_data():
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            pass
    return {"log_channels": {}, "warnings": {}}


def save_data():
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(DATA, f, indent=2)


DATA = load_data()

# ----------------------------- BOT SETUP ------------------------------------

intents = discord.Intents.default()
intents.members = True
intents.message_content = True


class SecurityBot(commands.Bot):
    def __init__(self):
        super().__init__(command_prefix="!", intents=intents)
        self.msg_history = defaultdict(lambda: deque(maxlen=20))  # (guild,user) -> (ts, msg)
        self.join_times = defaultdict(deque)                       # guild -> join timestamps
        self.raid_until = {}                                       # guild -> unix time

    async def setup_hook(self):
        await self.tree.sync()


bot = SecurityBot()

# ----------------------------- HELPERS --------------------------------------

def is_exempt(member: discord.Member) -> bool:
    p = member.guild_permissions
    return p.administrator or p.manage_messages or p.moderate_members


async def log(guild: discord.Guild, title: str, description: str, color=discord.Color.orange()):
    channel_id = DATA["log_channels"].get(str(guild.id))
    if not channel_id:
        return
    channel = guild.get_channel(channel_id)
    if not channel:
        return
    embed = discord.Embed(title=title, description=description, color=color,
                          timestamp=datetime.now(timezone.utc))
    try:
        await channel.send(embed=embed)
    except discord.HTTPException:
        pass


async def safe_timeout(member: discord.Member, minutes: int, reason: str) -> bool:
    try:
        await member.timeout(timedelta(minutes=minutes), reason=reason)
        return True
    except (discord.Forbidden, discord.HTTPException):
        return False


async def add_warning(member: discord.Member, reason: str, moderator: str) -> int:
    g = DATA["warnings"].setdefault(str(member.guild.id), {})
    user_warns = g.setdefault(str(member.id), [])
    user_warns.append({"reason": reason, "mod": moderator, "ts": int(time.time())})
    save_data()
    count = len(user_warns)

    if count >= WARN_KICK_AT:
        try:
            await member.kick(reason=f"Reached {count} warnings")
            await log(member.guild, "Auto-kick",
                      f"{member.mention} kicked after {count} warnings.", discord.Color.red())
        except (discord.Forbidden, discord.HTTPException):
            pass
    elif count >= WARN_TIMEOUT_AT:
        if await safe_timeout(member, WARN_TIMEOUT_MIN, f"Reached {count} warnings"):
            await log(member.guild, "Auto-timeout",
                      f"{member.mention} timed out {WARN_TIMEOUT_MIN} min after {count} warnings.")
    return count

# ----------------------------- EVENTS ---------------------------------------

@bot.event
async def on_ready():
    print(f"Logged in as {bot.user} ({bot.user.id})")


@bot.event
async def on_member_join(member: discord.Member):
    guild = member.guild
    now = time.time()

    # Account age check
    if MIN_ACCOUNT_AGE_DAYS > 0:
        age = datetime.now(timezone.utc) - member.created_at
        if age < timedelta(days=MIN_ACCOUNT_AGE_DAYS):
            try:
                await member.kick(reason=f"Account younger than {MIN_ACCOUNT_AGE_DAYS} days")
                await log(guild, "New account kicked",
                          f"{member} (`{member.id}`) - account age: {age.days}d", discord.Color.red())
            except (discord.Forbidden, discord.HTTPException):
                pass
            return

    # Raid detection
    joins = bot.join_times[guild.id]
    joins.append(now)
    while joins and now - joins[0] > RAID_JOIN_WINDOW:
        joins.popleft()

    if len(joins) >= RAID_JOIN_COUNT and bot.raid_until.get(guild.id, 0) < now:
        bot.raid_until[guild.id] = now + RAID_MODE_SECONDS
        await log(guild, "RAID MODE ACTIVATED",
                  f"{len(joins)} joins in {RAID_JOIN_WINDOW}s. New joiners will be kicked for "
                  f"{RAID_MODE_SECONDS // 60} minutes.", discord.Color.red())

    if bot.raid_until.get(guild.id, 0) > now:
        try:
            await member.kick(reason="Raid mode active")
            await log(guild, "Raid kick", f"{member} (`{member.id}`)", discord.Color.red())
        except (discord.Forbidden, discord.HTTPException):
            pass


@bot.event
async def on_message(message: discord.Message):
    if message.author.bot or not message.guild:
        return
    if not isinstance(message.author, discord.Member) or is_exempt(message.author):
        return

    member = message.author
    now = time.time()

    # Invite links
    if BLOCK_INVITES and INVITE_RE.search(message.content):
        try:
            await message.delete()
        except discord.HTTPException:
            pass
        count = await add_warning(member, "Posted invite link", "AutoMod")
        await log(message.guild, "Invite link removed",
                  f"{member.mention} in {message.channel.mention} (warnings: {count})")
        return

    # Mass mentions
    if len(message.mentions) + len(message.role_mentions) > MAX_MENTIONS or message.mention_everyone:
        try:
            await message.delete()
        except discord.HTTPException:
            pass
        await safe_timeout(member, SPAM_TIMEOUT_MIN, "Mass mention")
        await log(message.guild, "Mass mention",
                  f"{member.mention} in {message.channel.mention} - timed out {SPAM_TIMEOUT_MIN} min.",
                  discord.Color.red())
        return

    # Spam / flood / duplicates
    key = (message.guild.id, member.id)
    history = bot.msg_history[key]
    history.append((now, message))
    recent = [(t, m) for t, m in history if now - t <= SPAM_WINDOW]

    duplicates = sum(1 for _, m in recent if m.content and m.content == message.content)
    if len(recent) >= SPAM_COUNT or duplicates >= DUPLICATE_COUNT:
        history.clear()
        for _, m in recent:
            try:
                await m.delete()
            except discord.HTTPException:
                pass
        if await safe_timeout(member, SPAM_TIMEOUT_MIN, "Spam"):
            await log(message.guild, "Spam detected",
                      f"{member.mention} timed out {SPAM_TIMEOUT_MIN} min "
                      f"({len(recent)} msgs / {SPAM_WINDOW}s).")

    await bot.process_commands(message)

# ----------------------------- SLASH COMMANDS -------------------------------

@bot.tree.command(name="setlog", description="Set the moderation log channel")
@app_commands.checks.has_permissions(administrator=True)
async def setlog(interaction: discord.Interaction, channel: discord.TextChannel):
    DATA["log_channels"][str(interaction.guild.id)] = channel.id
    save_data()
    await interaction.response.send_message(f"Log channel set to {channel.mention}", ephemeral=True)


@bot.tree.command(name="warn", description="Warn a member")
@app_commands.checks.has_permissions(moderate_members=True)
async def warn(interaction: discord.Interaction, member: discord.Member, reason: str):
    if member.top_role >= interaction.user.top_role and interaction.user != interaction.guild.owner:
        return await interaction.response.send_message("You can't warn someone with an equal or higher role.", ephemeral=True)
    count = await add_warning(member, reason, str(interaction.user))
    await log(interaction.guild, "Warning issued",
              f"{member.mention} by {interaction.user.mention}\nReason: {reason}\nTotal: {count}")
    await interaction.response.send_message(f"{member.mention} warned ({count} total).")


@bot.tree.command(name="warnings", description="View a member's warnings")
@app_commands.checks.has_permissions(moderate_members=True)
async def warnings(interaction: discord.Interaction, member: discord.Member):
    warns = DATA["warnings"].get(str(interaction.guild.id), {}).get(str(member.id), [])
    if not warns:
        return await interaction.response.send_message("No warnings.", ephemeral=True)
    lines = [f"{i}. <t:{w['ts']}:d> - {w['reason']} (by {w['mod']})" for i, w in enumerate(warns, 1)]
    await interaction.response.send_message("\n".join(lines)[:1900], ephemeral=True)


@bot.tree.command(name="clearwarnings", description="Clear a member's warnings")
@app_commands.checks.has_permissions(moderate_members=True)
async def clearwarnings(interaction: discord.Interaction, member: discord.Member):
    DATA["warnings"].get(str(interaction.guild.id), {}).pop(str(member.id), None)
    save_data()
    await interaction.response.send_message(f"Cleared warnings for {member.mention}.", ephemeral=True)


@bot.tree.command(name="purge", description="Delete recent messages in this channel")
@app_commands.checks.has_permissions(manage_messages=True)
async def purge(interaction: discord.Interaction, amount: app_commands.Range[int, 1, 100]):
    await interaction.response.defer(ephemeral=True)
    deleted = await interaction.channel.purge(limit=amount)
    await interaction.followup.send(f"Deleted {len(deleted)} messages.", ephemeral=True)
    await log(interaction.guild, "Purge", f"{interaction.user.mention} deleted {len(deleted)} messages "
              f"in {interaction.channel.mention}")


@bot.tree.command(name="lockdown", description="Stop @everyone from sending messages in all text channels")
@app_commands.checks.has_permissions(administrator=True)
async def lockdown(interaction: discord.Interaction):
    await interaction.response.defer(ephemeral=True)
    everyone = interaction.guild.default_role
    for ch in interaction.guild.text_channels:
        try:
            await ch.set_permissions(everyone, send_messages=False, reason="Lockdown")
        except discord.HTTPException:
            pass
        await asyncio.sleep(0.3)  # avoid rate limits
    await log(interaction.guild, "LOCKDOWN", f"Enabled by {interaction.user.mention}", discord.Color.red())
    await interaction.followup.send("Server locked down. Use /unlock to reverse.", ephemeral=True)


@bot.tree.command(name="unlock", description="Reverse a lockdown")
@app_commands.checks.has_permissions(administrator=True)
async def unlock(interaction: discord.Interaction):
    await interaction.response.defer(ephemeral=True)
    everyone = interaction.guild.default_role
    for ch in interaction.guild.text_channels:
        try:
            await ch.set_permissions(everyone, send_messages=None, reason="Lockdown lifted")
        except discord.HTTPException:
            pass
        await asyncio.sleep(0.3)
    await log(interaction.guild, "Lockdown lifted", f"By {interaction.user.mention}", discord.Color.green())
    await interaction.followup.send("Lockdown lifted.", ephemeral=True)


@bot.tree.error
async def on_app_command_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    if isinstance(error, app_commands.MissingPermissions):
        msg = "You don't have permission to use this command."
    else:
        msg = "Something went wrong."
        print(f"Command error: {error}")
    if interaction.response.is_done():
        await interaction.followup.send(msg, ephemeral=True)
    else:
        await interaction.response.send_message(msg, ephemeral=True)


if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("Set DISCORD_TOKEN in your environment or .env file.")
    bot.run(TOKEN)
