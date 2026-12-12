#include "displayDriver.h"

#ifdef T_DISPLAY

#include <TFT_eSPI.h>
#include "media/images_320_170.h"
#include "media/myFonts.h"
#include "media/Free_Fonts.h"
#include "version.h"
#include "monitor.h"
#include "OpenFontRender.h"
#include "rotation.h"

#define WIDTH 340
#define HEIGHT 170

OpenFontRender render;
TFT_eSPI tft = TFT_eSPI();                  // Invoke library, pins defined in User_Setup.h
TFT_eSprite background = TFT_eSprite(&tft); // Invoke library sprite

static int8_t s_last_screen = -1;
static bool s_force_redraw = true;

struct MinerScreenCache
{
  String currentHashRate;
  String totalMHashes;
  String templates;
  String bestDiff;
  String completedShares;
  String timeMining;
  String valids;
  String temp;
  String currentTime;
};
static MinerScreenCache s_miner_cache;

static void tDisplay_RestoreBgRect(int32_t x, int32_t y, int32_t w, int32_t h,
                                   const uint16_t *img, int32_t imgW, int32_t imgH)
{
  if (x < 0) { w += x; x = 0; }
  if (y < 0) { h += y; y = 0; }
  if (x + w > imgW) w = imgW - x;
  if (y + h > imgH) h = imgH - y;
  if (w <= 0 || h <= 0) return;
  for (int32_t row = 0; row < h; ++row)
    background.pushImage(x, y + row, w, 1, img + (y + row) * imgW + x);
}

// Right-aligns a number in fixed per-character cells. OpenFontRender's own alignment
// uses the ink bounding box and per-glyph hinted advances, so the string shifts by a
// pixel as digits change. DigitalNumbers advances: digits 800/1000 em, '.' 100/1000 em.
static void tDisplay_DrawFixedNumber(const char *str, int32_t right_x, int32_t y, uint16_t color)
{
  const int32_t size = render.getFontSize();
  const int32_t digit_w = (size * 800 + 500) / 1000;
  const int32_t dot_w = (size * 100 + 500) / 1000;
  int32_t x = right_x;
  char ch[2] = {0, 0};
  for (int32_t i = (int32_t)strlen(str) - 1; i >= 0; --i)
  {
    ch[0] = str[i];
    x -= (ch[0] == '.' || ch[0] == ',') ? dot_w : digit_w;
    render.drawString(ch, x, y, color);
  }
}

void tDisplay_Init(void)
{
      //Init pin 15 to eneble 5V external power (LilyGo bug)
#ifdef PIN_ENABLE5V
    pinMode(PIN_ENABLE5V, OUTPUT);
    digitalWrite(PIN_ENABLE5V, HIGH);
#endif
  
  tft.init();
  #ifdef LILYGO_S3_T_EMBED
  tft.setRotation(ROTATION_270);
  #else
  tft.setRotation(ROTATION_90);
  #endif
  tft.setSwapBytes(true);                 // Swap the colour byte order when rendering
  background.createSprite(WIDTH, HEIGHT); // Background Sprite
  background.setSwapBytes(true);
  render.setDrawer(background);  // Link drawing object to background instance (so font will be rendered on background)
  render.setLineSpaceRatio(0.9); // Espaciado entre texto

  // Keep OpenFontRender's default (minimal) glyph cache: with cache hits its
  // alignment code reads a stale glyph bearing and text jitters by a pixel.

  // Load the font and check it can be read OK
  // if (render.loadFont(NotoSans_Bold, sizeof(NotoSans_Bold))) {
  if (render.loadFont(DigitalNumbers, sizeof(DigitalNumbers)))
  {
    Serial.println("Initialise error");
    return;
  }
}

void tDisplay_AlternateScreenState(void)
{
  int screen_state = digitalRead(TFT_BL);
  Serial.println("Switching display state");
  digitalWrite(TFT_BL, !screen_state);
  if (!screen_state)
    s_force_redraw = true;
}

void tDisplay_AlternateRotation(void)
{
  tft.setRotation( flipRotation(tft.getRotation()) );
  s_force_redraw = true;
}

void tDisplay_MinerScreen(unsigned long mElapsed)
{
  mining_data data = getMiningData(mElapsed);

  Serial.printf(">>> Completed %s share(s), %s Khashes, avg. hashrate %s KH/s\n",
                data.completedShares.c_str(), data.totalKHashes.c_str(), data.currentHashRate.c_str());

  if (digitalRead(TFT_BL) == LOW)
    return;

  bool full = s_force_redraw || (s_last_screen != 0);
  if (full)
  {
    s_force_redraw = false;
    s_last_screen = 0;

    // Full background + all fields once on screen entry/rotation/wake
    background.pushImage(0, 0, MinerWidth, MinerHeight, MinerScreen);

    render.setFontSize(35);
    render.setCursor(19, 118);
    render.setFontColor(TFT_BLACK);
    tDisplay_DrawFixedNumber(data.currentHashRate.c_str(), 118, 114, TFT_BLACK);

    render.setFontSize(18);
    render.rdrawString(data.totalMHashes.c_str(), 268, 138, TFT_BLACK);
    render.drawString(data.templates.c_str(), 186, 20, 0xDEDB);
    render.drawString(data.bestDiff.c_str(), 186, 48, 0xDEDB);
    render.drawString(data.completedShares.c_str(), 186, 76, 0xDEDB);

    render.setFontSize(14);
    render.rdrawString(data.timeMining.c_str(), 315, 104, 0xDEDB);

    render.setFontSize(24);
    render.drawString(data.valids.c_str(), 285, 56, 0xDEDB);

    render.setFontSize(10);
    render.rdrawString(data.temp.c_str(), 239, 1, TFT_BLACK);
    render.setFontSize(4);
    render.rdrawString("0", 244, 3, TFT_BLACK);

    render.setFontSize(10);
    render.rdrawString(data.currentTime.c_str(), 286, 1, TFT_BLACK);

    background.pushSprite(0, 0);

    s_miner_cache.currentHashRate = data.currentHashRate;
    s_miner_cache.totalMHashes    = data.totalMHashes;
    s_miner_cache.templates       = data.templates;
    s_miner_cache.bestDiff        = data.bestDiff;
    s_miner_cache.completedShares = data.completedShares;
    s_miner_cache.timeMining      = data.timeMining;
    s_miner_cache.valids          = data.valids;
    s_miner_cache.temp            = data.temp;
    s_miner_cache.currentTime     = data.currentTime;
    return;
  }

  // Partial 1 Hz updates: restore & push only the dirty rectangles that changed
  if (data.currentHashRate != s_miner_cache.currentHashRate)
  {
    tDisplay_RestoreBgRect(4, 112, 118, 50, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(35);
    tDisplay_DrawFixedNumber(data.currentHashRate.c_str(), 118, 114, TFT_BLACK);
    background.pushSprite(4, 112, 4, 112, 118, 50);
    s_miner_cache.currentHashRate = data.currentHashRate;
  }
  if (data.totalMHashes != s_miner_cache.totalMHashes)
  {
    tDisplay_RestoreBgRect(150, 136, 122, 24, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(18);
    render.rdrawString(data.totalMHashes.c_str(), 268, 138, TFT_BLACK);
    background.pushSprite(150, 136, 150, 136, 122, 24);
    s_miner_cache.totalMHashes = data.totalMHashes;
  }
  if (data.templates != s_miner_cache.templates)
  {
    tDisplay_RestoreBgRect(184, 18, 96, 24, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(18);
    render.drawString(data.templates.c_str(), 186, 20, 0xDEDB);
    background.pushSprite(184, 18, 184, 18, 96, 24);
    s_miner_cache.templates = data.templates;
  }
  if (data.bestDiff != s_miner_cache.bestDiff)
  {
    tDisplay_RestoreBgRect(184, 46, 96, 24, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(18);
    render.drawString(data.bestDiff.c_str(), 186, 48, 0xDEDB);
    background.pushSprite(184, 46, 184, 46, 96, 24);
    s_miner_cache.bestDiff = data.bestDiff;
  }
  if (data.completedShares != s_miner_cache.completedShares)
  {
    tDisplay_RestoreBgRect(184, 74, 96, 24, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(18);
    render.drawString(data.completedShares.c_str(), 186, 76, 0xDEDB);
    background.pushSprite(184, 74, 184, 74, 96, 24);
    s_miner_cache.completedShares = data.completedShares;
  }
  if (data.timeMining != s_miner_cache.timeMining)
  {
    tDisplay_RestoreBgRect(184, 102, 134, 20, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(14);
    render.rdrawString(data.timeMining.c_str(), 315, 104, 0xDEDB);
    background.pushSprite(184, 102, 184, 102, 134, 20);
    s_miner_cache.timeMining = data.timeMining;
  }
  if (data.valids != s_miner_cache.valids)
  {
    tDisplay_RestoreBgRect(282, 54, 38, 28, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(24);
    render.drawString(data.valids.c_str(), 285, 56, 0xDEDB);
    background.pushSprite(282, 54, 282, 54, 38, 28);
    s_miner_cache.valids = data.valids;
  }
  if (data.temp != s_miner_cache.temp)
  {
    tDisplay_RestoreBgRect(210, 0, 38, 15, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(10);
    render.rdrawString(data.temp.c_str(), 239, 1, TFT_BLACK);
    render.setFontSize(4);
    render.rdrawString("0", 244, 3, TFT_BLACK);
    background.pushSprite(210, 0, 210, 0, 38, 15);
    s_miner_cache.temp = data.temp;
  }
  if (data.currentTime != s_miner_cache.currentTime)
  {
    tDisplay_RestoreBgRect(249, 0, 40, 15, MinerScreen, MinerWidth, MinerHeight);
    render.setFontSize(10);
    render.rdrawString(data.currentTime.c_str(), 286, 1, TFT_BLACK);
    background.pushSprite(249, 0, 249, 0, 40, 15);
    s_miner_cache.currentTime = data.currentTime;
  }
}

void tDisplay_ClockScreen(unsigned long mElapsed)
{
  clock_data data = getClockData(mElapsed);

  Serial.printf(">>> Completed %s share(s), %s Khashes, avg. hashrate %s KH/s\n",
                data.completedShares.c_str(), data.totalKHashes.c_str(), data.currentHashRate.c_str());

  if (digitalRead(TFT_BL) == LOW)
    return;
  s_last_screen = 1;
  s_force_redraw = false;

  // Print background screen
  background.pushImage(0, 0, minerClockWidth, minerClockHeight, minerClockScreen);

  // Hashrate
  render.setFontSize(25);
  render.setCursor(19, 122);
  render.setFontColor(TFT_BLACK);
  render.rdrawString(data.currentHashRate.c_str(), 94, 129, TFT_BLACK);

  // Print BTC Price
  background.setFreeFont(FSSB9);
  background.setTextSize(1);
  background.setTextDatum(TL_DATUM);
  background.setTextColor(TFT_BLACK);
  background.drawString(data.btcPrice.c_str(), 202, 3, GFXFF);

  // Print BlockHeight
  render.setFontSize(18);
  render.rdrawString(data.blockHeight.c_str(), 254, 140, TFT_BLACK);

  // Print Hour
  background.setFreeFont(FF23);
  background.setTextSize(2);
  background.setTextColor(0xDEDB, TFT_BLACK);

  background.drawString(data.currentTime.c_str(), 130, 50, GFXFF);

  // Push prepared background to screen
  background.pushSprite(0, 0);
}

void tDisplay_GlobalHashScreen(unsigned long mElapsed)
{
  coin_data data = getCoinData(mElapsed);

  Serial.printf(">>> Completed %s share(s), %s Khashes, avg. hashrate %s KH/s\n",
                data.completedShares.c_str(), data.totalKHashes.c_str(), data.currentHashRate.c_str());

  if (digitalRead(TFT_BL) == LOW)
    return;
  s_last_screen = 2;
  s_force_redraw = false;

  // Print background screen
  background.pushImage(0, 0, globalHashWidth, globalHashHeight, globalHashScreen);

  // Print BTC Price
  background.setFreeFont(FSSB9);
  background.setTextSize(1);
  background.setTextDatum(TL_DATUM);
  background.setTextColor(TFT_BLACK);
  background.drawString(data.btcPrice.c_str(), 198, 3, GFXFF);

  // Print Hour
  background.setFreeFont(FSSB9);
  background.setTextSize(1);
  background.setTextDatum(TL_DATUM);
  background.setTextColor(TFT_BLACK);
  background.drawString(data.currentTime.c_str(), 268, 3, GFXFF);

  // Print Last Pool Block
  background.setFreeFont(FSS9);
  background.setTextDatum(TR_DATUM);
  background.setTextColor(0x9C92);
  background.drawString(data.halfHourFee.c_str(), 302, 52, GFXFF);

  // Print Difficulty
  background.setFreeFont(FSS9);
  background.setTextDatum(TR_DATUM);
  background.setTextColor(0x9C92);
  background.drawString(data.netwrokDifficulty.c_str(), 302, 88, GFXFF);

  // Print Global Hashrate
  render.setFontSize(17);
  render.rdrawString(data.globalHashRate.c_str(), 274, 145, TFT_BLACK);

  // Print BlockHeight
  render.setFontSize(28);
  render.rdrawString(data.blockHeight.c_str(), 140, 104, 0xDEDB);

  // Draw percentage rectangle
  int x2 = 2 + (138 * data.progressPercent / 100);
  background.fillRect(2, 149, x2, 168, 0xDEDB);

  // Print Remaining BLocks
  background.setTextFont(FONT2);
  background.setTextSize(1);
  background.setTextDatum(MC_DATUM);
  background.setTextColor(TFT_BLACK);
  background.drawString(data.remainingBlocks.c_str(), 72, 159, FONT2);

  // Push prepared background to screen
  background.pushSprite(0, 0);
}


void tDisplay_BTCprice(unsigned long mElapsed)
{
  clock_data data = getClockData(mElapsed);
  data.currentDate ="01/12/2023";
  
  //if(data.currentDate.indexOf("12/2023")>) { tDisplay_ChristmasContent(data); return; }

  Serial.printf(">>> Completed %s share(s), %s Khashes, avg. hashrate %s KH/s\n",
                data.completedShares.c_str(), data.totalKHashes.c_str(), data.currentHashRate.c_str());

  if (digitalRead(TFT_BL) == LOW)
    return;
  s_last_screen = 3;
  s_force_redraw = false;

  // Print background screen
  background.pushImage(0, 0, priceScreenWidth, priceScreenHeight, priceScreen);

  // Hashrate
  render.setFontSize(25);
  render.setCursor(19, 122);
  render.setFontColor(TFT_BLACK);
  render.rdrawString(data.currentHashRate.c_str(), 94, 129, TFT_BLACK);

  // Print BlockHeight
  render.setFontSize(18);
  render.rdrawString(data.blockHeight.c_str(), 254, 138, TFT_WHITE);

  // Print Hour
  
  background.setFreeFont(FSSB9);
  background.setTextSize(1);
  background.setTextDatum(TL_DATUM);
  background.setTextColor(TFT_BLACK);
  background.drawString(data.currentTime.c_str(), 222, 3, GFXFF);

  // Print BTC Price 
  background.setFreeFont(FF24);
  background.setTextDatum(TR_DATUM);
  background.setTextSize(1);
  background.setTextColor(0xDEDB, TFT_BLACK);
  background.drawString(data.btcPrice.c_str(), 300, 58, GFXFF);

  // Push prepared background to screen
  background.pushSprite(0, 0);
}

void tDisplay_LoadingScreen(void)
{
  tft.fillScreen(TFT_BLACK);
  tft.pushImage(0, 0, initWidth, initHeight, initScreen);
  tft.setTextColor(TFT_BLACK);
  tft.drawString(CURRENT_VERSION, 24, 147, FONT2);
}

void tDisplay_SetupScreen(void)
{
  tft.pushImage(0, 0, setupModeWidth, setupModeHeight, setupModeScreen);
}

void tDisplay_AnimateCurrentScreen(unsigned long frame)
{
}

void tDisplay_DoLedStuff(unsigned long frame)
{
}

CyclicScreenFunction tDisplayCyclicScreens[] = {tDisplay_MinerScreen, tDisplay_ClockScreen, tDisplay_GlobalHashScreen, tDisplay_BTCprice};

DisplayDriver tDisplayDriver = {
    tDisplay_Init,
    tDisplay_AlternateScreenState,
    tDisplay_AlternateRotation,
    tDisplay_LoadingScreen,
    tDisplay_SetupScreen,
    tDisplayCyclicScreens,
    tDisplay_AnimateCurrentScreen,
    tDisplay_DoLedStuff,
    SCREENS_ARRAY_SIZE(tDisplayCyclicScreens),
    0,
    WIDTH,
    HEIGHT};
#endif
