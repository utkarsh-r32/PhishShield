/**
 * PhishShield Gmail Add-on
 * Gmail Integration + Security Analysis UI
 */

const PHISHSHIELD_API =
  'https://phishshield-app.onrender.com';

const TOKEN_PROPERTY =
  'PHISHSHIELD_GMAIL_TOKEN';


/**
 * ============================================================
 * TOKEN HELPERS
 * ============================================================
 */

function getStoredToken() {

  return PropertiesService
    .getUserProperties()
    .getProperty(TOKEN_PROPERTY);

}


function clearStoredToken() {

  PropertiesService
    .getUserProperties()
    .deleteProperty(TOKEN_PROPERTY);

}


function setStoredToken(token) {

  PropertiesService
    .getUserProperties()
    .setProperty(
      TOKEN_PROPERTY,
      token
    );

}


// A proxy's 401 page does not prove that a Gmail token was revoked.
function isGmailTokenRejected(response) {
  if (response.getResponseCode() !== 401) return false;
  try {
    return JSON.parse(response.getContentText()).code === 'GMAIL_TOKEN_REJECTED';
  } catch (error) {
    return false;
  }
}

// True means verified, false means rejected, null means temporarily unknown.
function verifyConnectionToken(token) {

  try {

    const response =
      UrlFetchApp.fetch(

        PHISHSHIELD_API +
        '/api/integrations/gmail/status',

        {
          method: 'get',
          headers: {
            Authorization:
              'Bearer ' + token
          },
          muteHttpExceptions:
            true
        }

      );

    const status =
      response.getResponseCode();

    if (isGmailTokenRejected(response)) {
      return false;
    }

    if (status === 200 && JSON.parse(response.getContentText()).connected === true) {
      return true;
    }

    return null;

  } catch (error) {

    console.error(
      'Token check failed:',
      error
    );

    return null;

  }

}


/**
 * ============================================================
 * HOMEPAGE
 * ============================================================
 */

function buildHomeCard() {

  const token =
    getStoredToken();

  if (!token) {
    return buildConnectCard();
  }

  /*
   * Never advertise a healthy connection when the server no longer
   * accepts the token: it can be revoked, or lost with a database
   * migration, and the homepage used to keep claiming "CONNECTED".
   */
  const verified = verifyConnectionToken(token);
  if (verified === false) {
    if (getStoredToken() === token) clearStoredToken();
    return buildConnectCard();
  }
  if (verified === null) {
    return createErrorCard('Cannot verify Gmail right now. Your token is saved. Reopen the add-on to retry.');
  }

  return buildConnectedCard();
}


function buildConnectedCard() {

  return CardService.newCardBuilder()

    .setHeader(
      CardService.newCardHeader()
        .setTitle('🛡️ PhishShield')
        .setSubtitle('Gmail Security Protection')
        .setImageUrl(
          PHISHSHIELD_API + '/phishshield-logo.png'
        )
        .setImageAltText('PhishShield')
    )

    .addSection(

      CardService.newCardSection()

        .setHeader('CONNECTION STATUS')

        .addWidget(

          CardService.newTextParagraph()

            .setText(
              '<font color="#188038">' +
              '<b>✓ CONNECTED</b>' +
              '</font>' +
              '<br><br>' +
              '<font color="#5F6368">' +
              'PhishShield is connected to this Google account.' +
              '<br><br>' +
              'Open an email and analyze it directly from Gmail.' +
              '</font>'
            )

        )

    )

    .addSection(

      CardService.newCardSection()

        .setHeader('PROTECTION')

        .addWidget(

          CardService.newTextParagraph()

            .setText(
              '<b>Phishing Email Detection</b>' +
              '<br>' +
              '<font color="#5F6368">' +
              'Analyze suspicious emails for phishing indicators, ' +
              'risk signals and security anomalies.' +
              '</font>'
            )

        )

    )

    .addSection(

      CardService.newCardSection()

        .addWidget(

          CardService.newTextButton()

            .setText('DISCONNECT PHISHSHIELD')

            .setOnClickAction(

              CardService.newAction()
                .setFunctionName(
                  'disconnectPhishShield'
                )

            )

        )

    )

    .build();
}


/**
 * ============================================================
 * GMAIL MESSAGE CARD
 * ============================================================
 */

function buildGmailCard(e) {

  const token =
    getStoredToken();

  if (!token) {
    return buildConnectCard();
  }

  /*
   * A revoked or stale token must not be presented as a working
   * connection: the user would only find out when an analysis fails.
   */
  const verified = verifyConnectionToken(token);
  if (verified === false) {
    if (getStoredToken() === token) clearStoredToken();
    return buildConnectCard();
  }
  if (verified === null) {
    return createErrorCard('Cannot verify Gmail right now. Your token is saved. Reopen the add-on to retry.');
  }

  return CardService.newCardBuilder()

    .setHeader(

      CardService.newCardHeader()

        .setTitle('🛡️ PhishShield')

        .setSubtitle(
          'Email Security Analysis'
        )

        .setImageUrl(
          PHISHSHIELD_API + '/phishshield-logo.png'
        )

        .setImageAltText(
          'PhishShield'
        )

    )

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'PROTECT YOUR INBOX'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              '<b>Suspicious email?</b>' +
              '<br><br>' +

              '<font color="#5F6368">' +
              'Analyze the currently opened email ' +
              'for phishing and security indicators.' +
              '</font>'

            )

        )

        .addWidget(

          CardService.newTextButton()

            .setText(
              'ANALYZE WITH PHISHSHIELD'
            )

            .setTextButtonStyle(
              CardService.TextButtonStyle.FILLED
            )

            .setBackgroundColor(
              '#2563EB'
            )

            .setOnClickAction(

              CardService.newAction()
                .setFunctionName(
                  'analyzeCurrentEmail'
                )

            )

        )

    )

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'WHAT WE CHECK'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              '✓ Sender and message signals' +
              '<br><br>' +

              '✓ Suspicious URLs' +
              '<br><br>' +

              '✓ Authentication indicators' +
              '<br><br>' +

              '✓ Phishing risk signals'

            )

        )

    )

    .build();
}


/**
 * ============================================================
 * CONNECTION CARD
 * ============================================================
 */

function buildConnectCard() {

  const tokenInput =
    CardService.newTextInput()

      .setFieldName(
        'connectionToken'
      )

      .setTitle(
        'PhishShield Connection Token'
      )

      .setHint(
        'Paste your PhishShield connection token'
      );


  const connectButton =
    CardService.newTextButton()

      .setText(
        'CONNECT PHISHSHIELD'
      )

      .setTextButtonStyle(
        CardService.TextButtonStyle.FILLED
      )

      .setBackgroundColor(
        '#2563EB'
      )

      .setOnClickAction(

        CardService.newAction()
          .setFunctionName(
            'saveConnectionToken'
          )

      );


  return CardService.newCardBuilder()

    .setHeader(

      CardService.newCardHeader()

        .setTitle(
          '🛡️ PhishShield'
        )

        .setSubtitle(
          'Gmail Security Integration'
        )

        .setImageUrl(
          PHISHSHIELD_API + '/phishshield-logo.png'
        )

        .setImageAltText(
          'PhishShield'
        )

    )

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'CONNECT YOUR ACCOUNT'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              '<b>Connect PhishShield to Gmail.</b>' +
              '<br><br>' +

              '<font color="#5F6368">' +
              'Generate a Gmail connection token from your ' +
              'PhishShield account and paste it below.' +
              '</font>'

            )

        )

        .addWidget(
          tokenInput
        )

        .addWidget(
          connectButton
        )

    )

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'SECURITY'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              'Your connection token is stored for ' +
              'this Google account and is used only to ' +
              'communicate with PhishShield.'

            )

        )

    )

    .build();
}


/**
 * ============================================================
 * SAVE CONNECTION TOKEN
 * ============================================================
 */

function saveConnectionToken(e) {

  try {

    const formInputs =
      e.commonEventObject &&
      e.commonEventObject.formInputs;

    const tokenField =
      formInputs &&
      formInputs.connectionToken;

    const values =
      tokenField &&
      tokenField.stringInputs &&
      tokenField.stringInputs.value;

    const token =
      values && values.length
        ? String(values[0]).trim()
        : '';


    if (
      !token ||
      token.length < 40
    ) {

      return createErrorCard(
        'Please enter a valid PhishShield connection token.'
      );

    }


    /*
    /*
     * Test the token before saving.
     *
     * The dedicated status endpoint is used instead of a test
     * analysis: it validates the token without storing an empty
     * investigation in the database.
     */

    const testResponse =
      UrlFetchApp.fetch(

        PHISHSHIELD_API +
        '/api/integrations/gmail/status',

        {

          method:
            'get',

          headers: {

            Authorization:
              'Bearer ' + token

          },

          muteHttpExceptions:
            true

        }

      );


    const status =
      testResponse.getResponseCode();


    if (status === 401) {

      return createErrorCard(

        'The PhishShield connection token is ' +
        'invalid or revoked.'

      );

    }


    if (
      status < 200 ||
      status >= 300
    ) {

      if (status >= 500) {

        return createErrorCard(
          'PhishShield server is currently unavailable.'
        );

      }


      return createErrorCard(

        'The PhishShield server could not validate ' +
        'the token (HTTP ' +
        status +
        ').'

      );

    }

    setStoredToken(token);


    return CardService.newCardBuilder()

      .setHeader(

        CardService.newCardHeader()

          .setTitle(
            '✓ PhishShield Connected'
          )

          .setSubtitle(
            'Gmail Security Integration'
          )

          .setImageUrl(
            PHISHSHIELD_API + '/phishshield-logo.png'
          )

          .setImageAltText(
            'PhishShield'
          )

      )

      .addSection(

        CardService.newCardSection()

          .setHeader(
            'CONNECTION SUCCESSFUL'
          )

          .addWidget(

            CardService.newTextParagraph()

              .setText(

                '<font color="#188038">' +
                '<b>✓ Your account is connected.</b>' +
                '</font>' +

                '<br><br>' +

                '<font color="#5F6368">' +
                'Open any Gmail message and click ' +
                '<b>Analyze with PhishShield</b>.' +
                '</font>'

              )

          )

      )

      .build();


  } catch (error) {

    console.error(error);

    return createErrorCard(

      'Connection failed: ' +
      error.message

    );

  }

}


/**
 * ============================================================
 * DISCONNECT
 * ============================================================
 */

function disconnectPhishShield() {

  try {

    const token =
      getStoredToken();


    if (token) {

      /*
       * Revoke the token on the server. The endpoint is authenticated with
       * the same Bearer token, so only this connection is revoked.
       */
      const response =
        UrlFetchApp.fetch(

          PHISHSHIELD_API +
          '/api/integrations/gmail/disconnect',

          {
            method: 'post',
            headers: {
              Authorization:
                'Bearer ' + token
            },
            muteHttpExceptions:
              true
          }

        );


      if (response.getResponseCode() >= 500) {

        console.error(
          'PhishShield server error while revoking:',
          response.getResponseCode()
        );

      }

    }


  } catch (error) {

    console.error(
      'Disconnect error:',
      error
    );


  } finally {

    clearStoredToken();

  }


  return buildConnectCard();

}


/**
 * ============================================================
 * ANALYZE CURRENT EMAIL
 * ============================================================
 */

function analyzeCurrentEmail(e) {

  try {

    if (
      !e ||
      !e.gmail ||
      !e.gmail.messageId
    ) {

      return createErrorCard(

        'Unable to access the current Gmail message.'

      );

    }


    const messageId =
      e.gmail.messageId;


    const accessToken =
      e.gmail.accessToken;


    if (!accessToken) {

      return createErrorCard(

        'Gmail did not provide a message access token.'

      );

    }


    GmailApp.setCurrentMessageAccessToken(
      accessToken
    );


    const message =
      GmailApp.getMessageById(
        messageId
      );


    if (!message) {

      return createErrorCard(

        'The current Gmail message could not be found.'

      );

    }


    const payload =
      buildAnalysisPayload(
        message
      );


    return sendToPhishShield(
      payload
    );


  } catch (error) {

    console.error(error);

    return createErrorCard(

      'Analysis failed: ' +
      error.message

    );

  }

}


/**
 * ============================================================
 * BUILD THE ANALYSIS PAYLOAD
 * ============================================================
 */

/**
 * The raw RFC 822 message is preferred: it carries the real headers
 * (Return-Path, Reply-To, Authentication-Results) and any attachments, so
 * the server can apply the same checks as for an uploaded .eml file.
 * Only when the raw message is unavailable (or too large) does the add-on
 * fall back to the individual fields.
 */

function buildAnalysisPayload(message) {

  let raw = '';

  try {

    if (
      typeof message.getRawContent ===
      'function'
    ) {
      raw =
        message.getRawContent() ||
        '';
    }

  } catch (error) {

    console.error(
      'Raw content unavailable:',
      error
    );

    raw = '';

  }


  /*
   * Very large messages are sent field by field, the server refuses
   * payloads above 10 MB.
   */
  if (raw && raw.length <= 6 * 1024 * 1024) {

    return {
      provider:
        'gmail',

      raw:
        raw
    };

  }


  return {
    provider:
      'gmail',

    message: {

      from:
        message.getFrom(),

      to:
        message.getTo(),

      cc:
        message.getCc(),

      replyTo:
        readReplyTo(message),

      subject:
        message.getSubject(),

      date:
        readDate(message),

      body:
        message.getPlainBody()

    }
  };

}


/**
 * The date is optional: a message without a valid date must not
 * abort the analysis.
 */

function readDate(message) {

  try {

    const date =
      message.getDate();

    if (
      date &&
      typeof date.toISOString ===
      'function'
    ) {
      return date.toISOString();
    }

    if (date) {
      return String(date);
    }

  } catch (error) {

    console.error(
      'Date unavailable:',
      error
    );

  }

  return '';

}


function readReplyTo(message) {

  try {

    if (
      typeof message.getReplyTo ===
      'function'
    ) {
      return (
        message.getReplyTo() ||
        ''
      );
    }

  } catch (error) {

    console.error(
      'Reply-To unavailable:',
      error
    );

  }

  return '';

}


/**
 * ============================================================
 * SEND EMAIL TO PHISHSHIELD
 * ============================================================
 */

function sendToPhishShield(payload) {

  try {

    const token =
      getStoredToken();


    if (!token) {

      return buildConnectCard();

    }


    const response =
      UrlFetchApp.fetch(

        PHISHSHIELD_API +
        '/api/v1/analyze-gmail',

        {

          method:
            'post',

          contentType:
            'application/json',

          headers: {

            Authorization:
              'Bearer ' + token

          },

          payload:
            JSON.stringify(payload),

          muteHttpExceptions:
            true

        }

      );


    const status =
      response.getResponseCode();


    const text =
      response.getContentText();


    if (isGmailTokenRejected(response)) {
      if (getStoredToken() === token) clearStoredToken();
      return buildConnectCard();
    }
    if (status === 401) {
      return createErrorCard('Unable to verify this request. Your token is saved. Please retry.');
    }

    if (status === 413) {

      return createErrorCard(

        'This message is too large to analyze.'

      );

    }


    if (
      status < 200 ||
      status >= 300
    ) {

      console.error(

        'PhishShield API error:',
        status,
        text

      );


      return createErrorCard(

        'PhishShield server returned HTTP ' +
        status

      );

    }


    /*
     * A 200 response that is not JSON means the request did not reach
     * the API (for example an HTML error page). Report that instead of
     * claiming that the server is unreachable.
     */

    let result;

    try {

      result =
        JSON.parse(text);

    } catch (parseError) {

      console.error(
        'Unexpected response:',
        text
      );

      return createErrorCard(

        'PhishShield returned an unexpected ' +
        'response. Please try again.'

      );

    }


    return createResultCard(
      result
    );


  } catch (error) {

    console.error(error);

    return createErrorCard(

      'Could not connect to PhishShield: ' +
      error.message

    );

  }

}


/**
 * ============================================================
 * RESULT CARD
 * ============================================================
 */

function createResultCard(result) {

  const investigation =
    result.investigation ||
    result;


  const scoring =
    investigation.scoring ||
    {};


  /*
   * A missing score must not be shown as "0 / 100": that would look
   * like a clean bill of health for a result that was never scored.
   */

  const hasScore =
    scoring.score !==

      undefined &&
    scoring.score !==

      null;


  const score =
    Number(
      scoring.score ?? 0
    );


  const scoreText =
    hasScore
      ? String(score) +
        ' / 100'
      : '— / 100';


  const risk =
    String(

      scoring.riskCategory ||
      'UNKNOWN'

    ).toUpperCase();


  const factors =
    Array.isArray(
      scoring.factors
    )

      ? scoring.factors

      : [];


  /*
   * ----------------------------------------------------------
   * Risk configuration
   * ----------------------------------------------------------
   */

  let riskColor =
    '#5F6368';

  let riskIcon =
    '●';

  let riskMessage =
    'Security analysis completed.';


  if (
    risk === 'SAFE'
  ) {

    riskColor =
      '#188038';

    riskIcon =
      '✓';

    riskMessage =
      'No major phishing indicators detected.';

  }


  else if (
    risk === 'SUSPICIOUS'
  ) {

    riskColor =
      '#F9AB00';

    riskIcon =
      '!';

    riskMessage =
      'Some suspicious indicators were detected.';

  }


  else if (
    risk === 'HIGH RISK'
  ) {

    riskColor =
      '#E37400';

    riskIcon =
      '!';

    riskMessage =
      'Multiple phishing indicators were detected.';

  }


  else if (
    risk === 'CRITICAL'
  ) {

    riskColor =
      '#D93025';

    riskIcon =
      '⚠';

    riskMessage =
      'Strong phishing indicators were detected.';

  }


  /*
   * ----------------------------------------------------------
   * Findings
   * ----------------------------------------------------------
   */

  let findingsHtml =

    '<font color="#5F6368">' +
    'No individual findings were returned.' +
    '</font>';


  if (
    factors.length > 0
  ) {

    /*
     * Show every finding, but keep the card readable: the first eight
     * are listed in full and the remainder are counted. Hiding findings
     * silently would make the card disagree with the server verdict.
     */

    const shownFactors =
      factors.slice(0, 8);


    findingsHtml =

      shownFactors

        .map(function(factor) {

          const title =
            escapeHtml(

              factor.title ||
              factor.category ||
              'Security finding'

            );


          const description =
            escapeHtml(

              factor.desc ||
              ''

            );


          const points =
            Number(
              factor.points || 0
            );


          return (

            '<b>• ' +
            title +
            '</b>' +

            '<br>' +

            '<font color="#5F6368">' +
            description +
            '</font>' +

            '<br>' +

            '<font color="#D93025">' +
            '<b>+' +
            points +
            ' risk points</b>' +
            '</font>'

          );

        })

        .join(
          '<br><br>'
        );


    if (
      factors.length > shownFactors.length
    ) {

      findingsHtml +=

        '<br><br>' +

        '<font color="#5F6368">' +
        'and ' +
        (factors.length - shownFactors.length) +
        ' more finding(s). See the investigation for the full list.' +
        '</font>';

    }

  }


  /*
   * ----------------------------------------------------------
   * Score bar
   * ----------------------------------------------------------
   */

  const filled =
    Math.min(

      10,

      Math.max(

        0,

        Math.round(
          score / 10
        )

      )

    );


  const empty =
    10 - filled;


  let scoreBar =
    '';


  for (
    let i = 0;
    i < filled;
    i++
  ) {

    scoreBar +=
      '■';

  }


  for (
    let i = 0;
    i < empty;
    i++
  ) {

    scoreBar +=
      '□';

  }


  /*
   * ----------------------------------------------------------
   * Build result card
   * ----------------------------------------------------------
   */

  return CardService.newCardBuilder()


    /*
     * ========================================================
     * HEADER
     * ========================================================
     */

    .setHeader(

      CardService.newCardHeader()

        .setTitle(
          '🛡️ PhishShield'
        )

        .setSubtitle(
          'Security Analysis Result'
        )

        .setImageUrl(
          PHISHSHIELD_API +
          '/phishshield-logo.png'
        )

        .setImageAltText(
          'PhishShield'
        )

    )


    /*
     * ========================================================
     * SECURITY STATUS
     * ========================================================
     */

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'SECURITY STATUS'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              '<font size="large" color="' +
              riskColor +
              '">' +

              '<b>' +
              riskIcon +
              ' ' +
              escapeHtml(risk) +
              '</b>' +

              '</font>' +

              '<br><br>' +

              '<font color="#5F6368">' +
              riskMessage +
              '</font>'

            )

        )

    )


    /*
     * ========================================================
     * RISK SCORE
     * ========================================================
     */

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'RISK SCORE'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              '<font size="large">' +

              '<b>' +
              scoreText +
              '</b>' +

              '</font>' +

              '<br><br>' +

              '<font color="' +
              riskColor +
              '">' +

              scoreBar +

              '</font>' +

              '<br><br>' +

              '<font color="#5F6368">' +
              'Higher scores indicate more suspicious signals.' +
              '</font>'

            )

        )

    )


    /*
     * ========================================================
     * KEY FINDINGS
     * ========================================================
     */

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'KEY FINDINGS'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(
              findingsHtml
            )

        )

    )


    /*
     * ========================================================
     * ANALYSIS SUMMARY
     * ========================================================
     */

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'ANALYSIS SUMMARY'
        )

        .addWidget(

          CardService.newDecoratedText()

            .setTopLabel(
              'Detection Engine'
            )

            .setText(
              'PhishShield Security Analysis'
            )

        )

        .addWidget(

          CardService.newDecoratedText()

            .setTopLabel(
              'Analysis Status'
            )

            .setText(
              '✓ Analysis completed'
            )

        )

    )


    /*
     * ========================================================
     * FULL INVESTIGATION BUTTON
     * ========================================================
     */

    .addSection(

      CardService.newCardSection()

        .addWidget(

          CardService.newTextButton()

            .setText(
              'VIEW FULL INVESTIGATION'
            )

            .setTextButtonStyle(
              CardService.TextButtonStyle.FILLED
            )

            .setBackgroundColor(
              '#2563EB'
            )

            .setOpenLink(

              CardService.newOpenLink()

                .setUrl(
                  PHISHSHIELD_API
                )

                .setOpenAs(
                  CardService.OpenAs.FULL_SIZE
                )

                .setOnClose(
                  CardService.OnClose.NOTHING
                )

            )

        )

    )

    .build();

}


/**
 * ============================================================
 * ERROR CARD
 * ============================================================
 */

function createErrorCard(message) {

  return CardService.newCardBuilder()

    .setHeader(

      CardService.newCardHeader()

        .setTitle(
          '🛡️ PhishShield'
        )

        .setSubtitle(
          'Analysis Error'
        )

        .setImageUrl(
          PHISHSHIELD_API +
          '/phishshield-logo.png'
        )

        .setImageAltText(
          'PhishShield'
        )

    )

    .addSection(

      CardService.newCardSection()

        .setHeader(
          'ANALYSIS FAILED'
        )

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              '<font color="#D93025">' +
              '<b>Something went wrong.</b>' +
              '</font>' +

              '<br><br>' +

              escapeHtml(
                message
              )

            )

        )

    )

    .addSection(

      CardService.newCardSection()

        .addWidget(

          CardService.newTextParagraph()

            .setText(

              '<font color="#5F6368">' +
              'Please try analyzing the message again.' +
              '</font>'

            )

        )

    )

    .build();

}


/**
 * ============================================================
 * HTML ESCAPING
 * ============================================================
 */

function escapeHtml(value) {

  return String(value)

    .replace(
      /&/g,
      '&amp;'
    )

    .replace(
      /</g,
      '&lt;'
    )

    .replace(
      />/g,
      '&gt;'
    )

    .replace(
      /"/g,
      '&quot;'
    )

    .replace(
      /'/g,
      '&#039;'
    );

}