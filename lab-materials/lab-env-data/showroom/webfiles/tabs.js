// Execute when the DOM is fully loaded
document.addEventListener('DOMContentLoaded', function() {
    // Set the iframe source using the SERVER_URL variable
    document.querySelector("#firefox_tab iframe").src = `${SERVER_URL}/firefox/`;

    // Initialize Split.js with 50/50 split for both panes
    Split(['.left', '.right'], {
        sizes: [50, 50],
    });

    // If the vertical split is being used (from the original tabs.js)
    if (document.querySelector('.top') && document.querySelector('.bottom')) {
        Split(['.top', '.bottom'], {
            sizes: [65, 35],
            direction: 'vertical',
        });
    }
});
